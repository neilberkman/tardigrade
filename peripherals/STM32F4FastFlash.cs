// SPDX-License-Identifier: Apache-2.0
//
// Minimal STM32F4 FLASH-only peripheral for fast emulation.
//
// Registered at 0x40023C00 (STM32F4 FLASH register base), size 0x20.
// Counts program operations on PG 1->0 transitions (per-operation accurate).
// CPU stores locate each traced program, including unchanged words. Each PG
// deactivation reports one aligned dword with an explicit four-byte width.
// Monitor writes use snapshot differences. Fault targets capture a pre-write
// snapshot; count-only runs increment the counter without scanning flash.
//
// Non-uniform sector erase geometry for STM32F407/F4xx:
//   Sectors 0-3:  16 KB each
//   Sector  4:    64 KB
//   Sectors 5-11: 128 KB each

using System;
using System.Collections.Generic;
using System.Text;

using Antmicro.Renode.Core;
using Antmicro.Renode.Logging.Profiling;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Peripherals.Memory;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    public class STM32F4FastFlash : BasicDoubleWordPeripheral, IKnownSize, ITardigradeFaultInjectable
    {
        private FlashTiming timing;
        public FlashTiming OperationTiming
        {
            get => timing;
            set
            {
                if(timing == value)
                {
                    return;
                }
                if(operation.Busy || pgActive)
                {
                    throw new InvalidOperationException("Change flash timing while the controller is idle and PG is clear");
                }
                programBuffer.Invalidate();
                timing = value;
                // Install before firmware enters its first programming window. Renode
                // may already have translated the store following the MMIO write.
                UpdateTimedHook();
            }
        }
        private readonly FlashProgramBuffer programBuffer = new FlashProgramBuffer();
        public FlashTimingCalibration TimingCalibration => operation.Calibration;
        private readonly FlashOperationTimer operation;

        private void ProgramStore(long offset, int width, ulong value, ulong pc)
        {
            programBuffer.UndoStore(Flash, offset, width);
            if(AnyFaultFired && FaultRequiresImmediateStop)
            {
                return;
            }
            if(operation.Busy)
            {
                return;
            }
            var data = FlashProgramBuffer.StoreBytes(value, width);
            operation.Start(OperationTiming == FlashTiming.Maximum ? 100UL : 16UL, () =>
            {
                if(Wear.FailureEnabled && Wear.RejectProgram(offset, width, pc))
                {
                    RecordWearError();
                    return;
                }
                programBuffer.Program(Flash, offset, data);
            });
        }

        private void FilterWearStore(long offset, int width, ulong value, ulong pc)
        {
            if(Wear.RejectProgram(offset, width, pc))
            {
                programBuffer.UndoStore(Flash, offset, width);
                RecordWearError();
            }
            else
            {
                programBuffer.RememberStore(offset, width, value);
            }
        }

        private void RecordWearError()
        {
            if((crValue & (1U << 25)) != 0) // ERRIE
            {
                wearStatus |= 1U << 1; // OPERR
            }
        }

        private uint wearStatus;
        private readonly FaultTracker tracker = new FaultTracker();

        public STM32F4FastFlash(IMachine machine) : base(machine)
        {
            tracker.Bind(machine, this);
            operation = new FlashOperationTimer(this);
        }

        public long Size => 0x20;

        // --- MappedMemory references ---

        public IMemory Flash { get; set; }
        public long FlashBaseAddress { get; set; } = 0x08000000;
        public long FlashSize { get; set; } = 0x100000;
        public int PageSize { get; set; } = 0x20000;
        public byte EraseFill { get; set; } = 0xFF;

        // --- Write tracking ---

        public ulong TotalWordWrites { get => tracker.TotalWordWrites; set => tracker.TotalWordWrites = value; }
        public ulong FaultAtWordWrite
        {
            get => tracker.FaultAtWordWrite;
            set
            {
                tracker.FaultAtWordWrite = value;
                UpdateTimedHook();
            }
        }
        public bool FaultFired { get => tracker.FaultFired; set => tracker.FaultFired = value; }
        public uint LastFaultAddress { get => tracker.LastFaultAddress; set => tracker.LastFaultAddress = value; }
        public ulong LastFaultPC { get => tracker.LastFaultPC; set => tracker.LastFaultPC = value; }
        public string LastFaultCallContext { get => tracker.LastFaultCallContext; set => tracker.LastFaultCallContext = value; }
        public RecoveryTraceTimes TraceTimes => tracker.TraceTimes;
        public string WriteCallContextToString() => tracker.WriteCallContextToString();
        public string EraseCallContextToString() => tracker.EraseCallContextToString();
        public void SetCallContextRanges(string spec) => tracker.SetCallContextRanges(spec);
        public void ClearCallContextRanges() => tracker.ClearCallContextRanges();
        public byte[] FaultFlashSnapshot { get => tracker.FaultFlashSnapshot; set => tracker.FaultFlashSnapshot = value; }
        public bool DriverErrorFired { get => tracker.DriverErrorFired; set => tracker.DriverErrorFired = value; }
        public bool DriverErrorRequiresReturnHook => true;

        public bool PerWriteAccurate => true;
        // Traces record the aligned dword containing the CPU store. Monitor
        // writes reconstruct the same four-byte event from a snapshot diff.
        public bool WriteTraceWidthExplicit => true;

        // Count-only runs skip scanning regardless of this setting.
        public bool SkipShadowScan { get; set; } = true;
        // Stored, no-op.
        public bool PassthroughMode { get; set; }
        // Stored but ignored; CPU stores locate traced words directly.
        public int DiffLookahead { get; set; } = 32;

        public void InvalidateShadow()
        {
            traceShadow = null;
            cpuStoresObserved = false;
            programBuffer.RefreshIfPrepared(Flash);
        }

        // --- Erase tracking ---

        public FlashWear Wear => tracker.Wear;

        public ulong TotalPageErases { get => tracker.TotalPageErases; set => tracker.TotalPageErases = value; }
        public ulong FaultAtPageErase { get => tracker.FaultAtPageErase; set => tracker.FaultAtPageErase = value; }
        public bool EraseFaultFired { get => tracker.EraseFaultFired; set => tracker.EraseFaultFired = value; }

        // --- Fault modes ---

        public int WriteFaultMode { get => tracker.WriteFaultMode; set => tracker.WriteFaultMode = value; }
        public uint CorruptionSeed { get => tracker.CorruptionSeed; set => tracker.CorruptionSeed = value; }
        public int EraseFaultMode { get => tracker.EraseFaultMode; set => tracker.EraseFaultMode = value; }
        public string MramTornWordMode { get => tracker.MramTornWordMode; set => tracker.MramTornWordMode = value; }
        public uint MramTornWordSeed { get => tracker.MramTornWordSeed; set => tracker.MramTornWordSeed = value; }
        public string TornWordMode { get => tracker.TornWordMode; set => tracker.TornWordMode = value; }
        public uint TornWordSeed { get => tracker.TornWordSeed; set => tracker.TornWordSeed = value; }
        public bool PreserveCountersAcrossReset { get => tracker.PreserveCountersAcrossReset; set => tracker.PreserveCountersAcrossReset = value; }

        public bool AnyFaultFired => tracker.AnyFaultFired;
        public bool FaultRequiresImmediateStop => tracker.FaultRequiresImmediateStop;

        // --- Write trace ---

        public bool WriteTraceEnabled
        {
            get => tracker.WriteTraceEnabled;
            set
            {
                tracker.WriteTraceEnabled = value;
                traceShadow = null;
                cpuStoresObserved = false;
                UpdateTimedHook();
            }
        }
        public int WriteTraceCount => tracker.WriteTraceCount;
        public int PersistentStoreCount => tracker.PersistentStoreCount;
        public string WriteTraceToString() => tracker.WriteTraceToString();
        public IEnumerable<Tuple<ulong, int, ulong, int, ulong, string>> DrainWriteTraceContexts()
            => tracker.DrainWriteTraceContexts();
        public void WriteTraceClear()
        {
            tracker.WriteTraceClear();
            traceShadow = null;
            cpuStoresObserved = false;
        }

        // --- Erase trace ---

        public bool EraseTraceEnabled { get => tracker.EraseTraceEnabled; set => tracker.EraseTraceEnabled = value; }
        public int EraseTraceCount => tracker.EraseTraceCount;
        public string EraseTraceToString() => tracker.EraseTraceToString();
        public void EraseTraceClear() => tracker.EraseTraceClear();

        // --- Read-fault injection stubs ---
        // STM32F4FastFlash uses MappedMemory for CPU reads (fast path),
        // so read-time interception is not possible.

        public bool ReadFaultEnabled { get; set; }
        public long ReadFaultAddress { get; set; } = -1;
        public uint ReadFaultSeed { get; set; }
        public int ReadFaultBitFlips { get; set; } = 1;
        public bool ReadFaultFired { get; set; }
        public ulong ReadFaultSkipCount { get; set; }
        public ulong ReadFaultTotalReads { get; set; }

        // --- FLASH register state ---

        private uint acrValue;
        private uint crValue = LOCK_BIT;
        private bool locked = true;
        private int keySequence;
        private bool pgActive;

        // Fault targets capture a fresh pre-write snapshot. Ordinary traced
        // CPU programs share a baseline shadow and update the observed word.
        private byte[] preFaultSnapshot;
        private byte[] traceShadow;
        private bool cpuStoresObserved;
        private int programStart;
        private int programEnd;

        // FLASH_CR bit definitions.
        private const uint PG_BIT    = 1U << 0;
        private const uint SER_BIT   = 1U << 1;
        private const uint SNB_SHIFT = 3;
        // STM32F42x/43x use five SNB bits.  Bank-2 sectors 12-23 are
        // encoded as 16-27 in FLASH_CR (the logical sector plus four).
        private const uint SNB_MASK  = 0x1FU << 3;
        private const uint STRT_BIT  = 1U << 16;
        private const uint LOCK_BIT  = 1U << 31;

        // FLASH unlock keys.
        private const uint KEY1 = 0x45670123U;
        private const uint KEY2 = 0xCDEF89ABU;

        // Sector geometry entry.  Uses an explicit struct instead of C# value
        // tuples to avoid mono/mscorlib assembly mismatch on Linux portable Renode.
        private struct FlashSector
        {
            public long Offset;
            public int Size;
            public FlashSector(long offset, int size) { Offset = offset; Size = size; }
        }

        // STM32F429 2 MiB dual-bank sector geometry (offset from flash base, size).
        // Bank 1 (sectors 0-11) and bank 2 (sectors 12-23) both use:
        //   4 x 16 KiB, 1 x 64 KiB, 7 x 128 KiB.
        private static readonly FlashSector[] Sectors = new[]
        {
            new FlashSector(0x00000L, 0x04000),   // Sector  0: 16 KB
            new FlashSector(0x04000L, 0x04000),   // Sector  1: 16 KB
            new FlashSector(0x08000L, 0x04000),   // Sector  2: 16 KB
            new FlashSector(0x0C000L, 0x04000),   // Sector  3: 16 KB
            new FlashSector(0x10000L, 0x10000),   // Sector  4: 64 KB
            new FlashSector(0x20000L, 0x20000),   // Sector  5: 128 KB
            new FlashSector(0x40000L, 0x20000),   // Sector  6: 128 KB
            new FlashSector(0x60000L, 0x20000),   // Sector  7: 128 KB
            new FlashSector(0x80000L, 0x20000),   // Sector  8: 128 KB
            new FlashSector(0xA0000L, 0x20000),   // Sector  9: 128 KB
            new FlashSector(0xC0000L, 0x20000),   // Sector 10: 128 KB
            new FlashSector(0xE0000L, 0x20000),   // Sector 11: 128 KB
            new FlashSector(0x100000L, 0x04000),  // Sector 12: 16 KB
            new FlashSector(0x104000L, 0x04000),  // Sector 13: 16 KB
            new FlashSector(0x108000L, 0x04000),  // Sector 14: 16 KB
            new FlashSector(0x10C000L, 0x04000),  // Sector 15: 16 KB
            new FlashSector(0x110000L, 0x10000),  // Sector 16: 64 KB
            new FlashSector(0x120000L, 0x20000),  // Sector 17: 128 KB
            new FlashSector(0x140000L, 0x20000),  // Sector 18: 128 KB
            new FlashSector(0x160000L, 0x20000),  // Sector 19: 128 KB
            new FlashSector(0x180000L, 0x20000),  // Sector 20: 128 KB
            new FlashSector(0x1A0000L, 0x20000),  // Sector 21: 128 KB
            new FlashSector(0x1C0000L, 0x20000),  // Sector 22: 128 KB
            new FlashSector(0x1E0000L, 0x20000),  // Sector 23: 128 KB
        };

        // ---------------------------------------------------------------
        // Read / Write overrides.
        // ---------------------------------------------------------------

        public override uint ReadDoubleWord(long offset)
        {
            switch(offset)
            {
                case 0x00: return acrValue;      // ACR
                case 0x04: return 0;             // KEYR: write-only
                case 0x08: return 0;             // OPTKEYR: ignored
                case 0x0C: return wearStatus | (operation.Busy ? (1U << 16) : 0);
                case 0x10: return crValue;       // CR
                case 0x14: return 0;             // OPTCR: ignored
                default:   return 0;
            }
        }

        public override void WriteDoubleWord(long offset, uint value)
        {
            switch(offset)
            {
                case 0x00: // ACR
                    acrValue = value;
                    break;
                case 0x04: // KEYR
                    HandleKeyr(value);
                    break;
                case 0x08: // OPTKEYR: ignored
                    break;
                case 0x0C: // SR: write one to clear
                    wearStatus &= ~value;
                    break;
                case 0x10: // CR
                    HandleCr(value);
                    break;
                case 0x14: // OPTCR: ignored
                    break;
            }
        }

        public override void Reset()
        {
            base.Reset();
            operation.Reset();
            UpdateTimedHook();
            programBuffer.Invalidate();
            tracker.Reset();
            wearStatus = 0;
            acrValue = 0;
            crValue = LOCK_BIT;
            locked = true;
            keySequence = 0;
            pgActive = false;
            preFaultSnapshot = null;
            traceShadow = null;
            cpuStoresObserved = false;
        }

        // ---------------------------------------------------------------
        // FLASH_KEYR unlock sequence.
        // ---------------------------------------------------------------

        private void HandleKeyr(uint key)
        {
            if(keySequence == 0 && key == KEY1)
            {
                keySequence = 1;
            }
            else if(keySequence == 1 && key == KEY2)
            {
                locked = false;
                crValue &= ~LOCK_BIT;
                keySequence = 0;
            }
            else
            {
                keySequence = 0;
            }
        }

        // ---------------------------------------------------------------
        // FLASH_CR handler.
        // ---------------------------------------------------------------

        private void HandleCr(uint newCr)
        {
            if(operation.Busy)
            {
                return;
            }
            // Setting LOCK always works.
            if((newCr & LOCK_BIT) != 0)
            {
                locked = true;
                crValue |= LOCK_BIT;
                if(pgActive)
                {
                    pgActive = false;
                    HandlePgDeactivation();
                }
                return;
            }

            if(locked)
            {
                return;
            }

            bool wasPgActive = pgActive;
            crValue = newCr;
            pgActive = (newCr & PG_BIT) != 0;

            // PG 0->1: entering programming mode.
            if(!wasPgActive && pgActive)
            {
                HandlePgActivation();
            }

            // PG 1->0: a write just completed.
            if(wasPgActive && !pgActive)
            {
                HandlePgDeactivation();
                UpdateTimedHook();
            }

            // SER + STRT: sector erase.
            ulong wearPc = Wear.Enabled ? CurrentCpuPc() : 0UL;
            if(FlashDurations.StartF4MassErase(OperationTiming, newCr, this, operation,
                sector => HandleErase(sector, wearPc), programBuffer))
            {
                crValue &= ~STRT_BIT;
                return;
            }
            if((newCr & SER_BIT) != 0 && (newCr & STRT_BIT) != 0)
            {
                int sectorNum = DecodeSectorNumber(newCr);
                if(OperationTiming == FlashTiming.Off)
                {
                    HandleErase(sectorNum, wearPc);
                }
                else if(sectorNum >= 0 && sectorNum < Sectors.Length && Flash != null
                    && Sectors[sectorNum].Offset + Sectors[sectorNum].Size <= FlashSize)
                {
                    if(!PassthroughMode && !AnyFaultFired && TotalPageErases + 1 == FaultAtPageErase)
                    {
                        HandleErase(sectorNum, wearPc);
                        programBuffer.RefreshIfPrepared(Flash);
                    }
                    else
                    {
                        var delay = FlashDurations.F4Sector(OperationTiming, newCr, Sectors[sectorNum].Size);
                        operation.Start(delay, () =>
                        {
                            HandleErase(sectorNum, wearPc);
                            programBuffer.RefreshIfPrepared(Flash);
                        });
                    }
                }
                crValue &= ~STRT_BIT;
            }
        }

        private static int DecodeSectorNumber(uint cr)
        {
            int encodedSector = (int)((cr & SNB_MASK) >> (int)SNB_SHIFT);
            if(encodedSector >= 0 && encodedSector <= 11)
            {
                return encodedSector;
            }
            if(encodedSector >= 16 && encodedSector <= 27)
            {
                return encodedSector - 4;
            }
            return -1;
        }

        // ---------------------------------------------------------------
        // PG activation: snapshot if needed for trace or fault.
        // ---------------------------------------------------------------

        public PersistentReadObserver ReadObserver => readObserver;
        private readonly PersistentReadObserver readObserver = new PersistentReadObserver();

        public void BeginFirstReadObservation(ICPU cpu = null)
        {
            readObserver.Begin(machine);
            readObserver.CaptureStartInstructions(cpu);
            if(cpu != null && PersistentReadObserver.TryRecordXipAtPc(readObserver, cpu, FlashBaseAddress, FlashSize))
            {
                return;
            }
            UpdateTimedHook();
        }

        public void StopFirstReadObservation()
        {
            readObserver.Stop();
            UpdateTimedHook();
        }

        private void OnCpuStore(ulong pc, MemoryOperation op, ulong virtualAddress,
                                ulong address, uint width, ulong value)
        {
            if(readObserver.Enabled && !readObserver.Observed && FlashSize > 0
               && (op == MemoryOperation.MemoryRead
                   || op == MemoryOperation.MemoryIORead
                   || op == MemoryOperation.InsnFetch))
            {
                var rAddr = (long)virtualAddress;
                if(rAddr >= FlashBaseAddress && rAddr < FlashBaseAddress + FlashSize)
                {
                    var rOff = rAddr - FlashBaseAddress;
                    if(PersistentReadObserver.TryRecordMemoryAccessRead(
                           readObserver, machine, this, op, pc, rOff, (ulong)rAddr, width))
                    {
                        if(timing == FlashTiming.Off && !Wear.FailureEnabled)
                        {
                            UpdateTimedHook();
                        }
                    }
                }
                return;
            }
            if(op != MemoryOperation.MemoryWrite)
            {
                return;
            }
            var offset = (long)address;
            if(offset >= FlashBaseAddress)
            {
                offset -= FlashBaseAddress;
            }
            if(offset >= 0 && offset <= FlashSize - width)
            {
                if(!pgActive)
                {
                    traceShadow = null;
                    cpuStoresObserved = false;
                    tracker.RecordPersistentStore(checked((int)offset), value, checked((int)width), pc, (ulong)(FlashBaseAddress + offset));
                    return;
                }
                cpuStoresObserved = true;
                programStart = Math.Min(programStart, checked((int)offset));
                programEnd = Math.Max(programEnd, checked((int)(offset + width)));
                if(OperationTiming != FlashTiming.Off)
                {
                    ProgramStore(offset, (int)width, value, pc);
                }
                else if(Wear.FailureEnabled)
                {
                    FilterWearStore(offset, (int)width, value, pc);
                }
            }
        }

        private readonly CpuMemoryAccessHook memoryAccessHooks = new CpuMemoryAccessHook();
        private bool timedHookInstalled;

        private void UpdateTimedHook()
        {
            bool enabled = (timing != FlashTiming.Off || Wear.FailureEnabled
                || WriteTraceEnabled
                || (!AnyFaultFired && FaultAtWordWrite != ulong.MaxValue
                    && TotalWordWrites < FaultAtWordWrite)
                || (readObserver.Enabled && !readObserver.Observed)) && machine.IsRegistered(this);
            if(enabled == timedHookInstalled && !(readObserver.Enabled && !readObserver.Observed)) return;
            FlashDurations.SetCpuWriteHook(machine, this, memoryAccessHooks, enabled ? (Antmicro.Renode.Peripherals.CPU.MemoryAccessHook)OnCpuStore : null,
                (first, last) => CpuMemoryAccessHook.Overlaps(first, last, 0, (ulong)FlashSize)
                    || CpuMemoryAccessHook.Overlaps(first, last, (ulong)FlashBaseAddress, (ulong)FlashSize),
                () => readObserver.Enabled && !readObserver.Observed);
            timedHookInstalled = enabled;
        }

        private void HandlePgActivation()
        {
            programStart = int.MaxValue;
            programEnd = -1;
            UpdateTimedHook();
            if(OperationTiming != FlashTiming.Off || Wear.FailureEnabled)
            {
                programBuffer.Prepare(Flash, FlashSize);
                UpdateTimedHook();
            }
            preFaultSnapshot = null;

            if(AnyFaultFired || Flash == null || FlashSize <= 0)
            {
                return;
            }

            // Need snapshot if: (a) next write is the fault target, or
            // (b) write trace is enabled (need to find changed address).
            bool needSnapshot = WriteTraceEnabled
                || TotalWordWrites + 1 == FaultAtWordWrite;

            if(needSnapshot)
            {
                if(WriteTraceEnabled && TotalWordWrites + 1 != FaultAtWordWrite)
                {
                    if(traceShadow == null || !cpuStoresObserved)
                    {
                        traceShadow = Flash.ReadBytes(0, checked((int)FlashSize));
                    }
                    preFaultSnapshot = traceShadow;
                }
                else
                {
                    preFaultSnapshot = Flash.ReadBytes(0, checked((int)FlashSize));
                }
            }
        }

        // ---------------------------------------------------------------
        // PG deactivation: count write, handle trace/fault.
        // ---------------------------------------------------------------

        private void HandlePgDeactivation()
        {
            if(AnyFaultFired || Flash == null || FlashSize <= 0)
            {
                return;
            }

            var writePc = CurrentCpuPc();

            if(preFaultSnapshot != null)
            {
                // CPU observations locate the word; monitor writes use a diff.
                int flashLen = checked((int)FlashSize);
                byte[] current = null;
                int changedOffset = -1;
                uint wordValue = 0;

                // A CPU store supplies the address even when programming leaves
                // the word unchanged. Such operations retain their trace index.
                if(programEnd > programStart && (programStart & ~3) + 4 >= programEnd)
                {
                    changedOffset = programStart & ~3;
                    wordValue = FaultTracker.ReadU32(Flash.ReadBytes(changedOffset, 4), 0);
                }
                else
                {
                    // Monitor writes do not pass through the CPU access hook.
                    cpuStoresObserved = false;
                    current = Flash.ReadBytes(0, flashLen);
                    for(int off = 0; off <= flashLen - 4; off += 4)
                    {
                        if(current[off]     != preFaultSnapshot[off]
                        || current[off + 1] != preFaultSnapshot[off + 1]
                        || current[off + 2] != preFaultSnapshot[off + 2]
                        || current[off + 3] != preFaultSnapshot[off + 3])
                        {
                            changedOffset = off;
                            wordValue = FaultTracker.ReadU32(current, changedOffset);
                            break;
                        }
                    }
                }

                if(changedOffset >= 0)
                {
                    tracker.PendingPC = writePc;
                    if(tracker.RecordWriteAndCheckFault(changedOffset, wordValue, 4))
                    {
                        if(current == null)
                        {
                            current = Flash.ReadBytes(0, flashLen);
                        }
                        FaultFired = true;
                        LastFaultAddress = (uint)(FlashBaseAddress + changedOffset);

                        // Build fault snapshot from the pre-write state.
                        var snap = new byte[flashLen];
                        Array.Copy(preFaultSnapshot, snap, flashLen);

                        if(WriteFaultMode == 0)
                        {
                            ApplyTornProgramAtOffset(snap, preFaultSnapshot, current,
                                changedOffset, flashLen);
                            Flash.WriteBytes(0, snap, 0, flashLen);
                            programBuffer.RefreshIfPrepared(Flash);
                            FaultFlashSnapshot = snap;
                        }
                        else
                        {
                            // Non-power faults continue on the same boot.  Persist
                            // the corrupted result into mapped flash now so the CPU
                            // observes it even if it reaches a boot marker before
                            // the sweep runner regains control.
                            var faultedCurrent = new byte[flashLen];
                            Array.Copy(current, faultedCurrent, flashLen);
                            ApplyWriteFaultAtOffset(faultedCurrent, preFaultSnapshot, current, changedOffset, flashLen);
                            Flash.WriteBytes(0, faultedCurrent, 0, flashLen);
                            programBuffer.RefreshIfPrepared(Flash);
                            FaultFlashSnapshot = faultedCurrent;
                        }
                    }
                    else if(WriteTraceEnabled)
                    {
                        traceShadow = preFaultSnapshot;
                        FaultTracker.WriteU32(traceShadow, changedOffset, wordValue);
                    }
                }
                else
                {
                    // No change found — still count the PG transition.
                    if(tracker.IncrementWriteCount(writePc))
                    {
                        FaultFired = true;
                        if(WriteFaultMode == 6)
                        {
                            DriverErrorFired = true;
                        }
                        LastFaultAddress = 0;
                        FaultFlashSnapshot = Flash.ReadBytes(0, flashLen);
                    }
                }

                if(WriteTraceEnabled && current != null && !AnyFaultFired)
                {
                    traceShadow = current;
                }

                preFaultSnapshot = null;
            }
            else
            {
                // Fast path: no snapshot, just count.
                if(tracker.IncrementWriteCount(writePc))
                {
                    FaultFired = true;
                    if(WriteFaultMode == 6)
                    {
                        DriverErrorFired = true;
                    }
                    LastFaultAddress = 0;
                    FaultFlashSnapshot = Flash.ReadBytes(0, checked((int)FlashSize));
                }
            }
        }

        // ---------------------------------------------------------------
        // Write fault application at a specific offset.
        // ---------------------------------------------------------------

        private static uint KeepOneToZeroTransitions(uint oldWord, uint newWord, uint keepMask)
        {
            uint bitsToFlip = oldWord & ~newWord;
            uint actuallyFlipped = bitsToFlip & keepMask;
            return oldWord & ~actuallyFlipped;
        }

        private void ApplyWriteFaultAtOffset(byte[] snap, byte[] pre, byte[] post, int off, int len)
        {
            if(off > len - 4)
            {
                return;
            }

            uint oldWord = FaultTracker.ReadU32(pre, off);
            uint newWord = FaultTracker.ReadU32(post, off);

            switch(WriteFaultMode)
            {
                case 1: // Bit corruption: keep only some intended 1->0 transitions.
                {
                    uint seed = tracker.BuildFaultSeed(off);
                    uint keepMask = FaultTracker.NextLcg(ref seed);
                    uint corrupted = KeepOneToZeroTransitions(oldWord, newWord, keepMask);
                    FaultTracker.WriteU32(snap, off, corrupted);
                    break;
                }
                case 2: // Silent write failure.
                {
                    uint silentValue = ((TotalWordWrites & 1UL) == 0UL) ? 0xFFFFFFFFU : 0x00000000U;
                    FaultTracker.WriteU32(snap, off, silentValue);
                    break;
                }
                case 3: // Write rejection: drop the write (keep old word).
                {
                    FaultTracker.WriteU32(snap, off, oldWord);
                    break;
                }
                case 6: // Driver error: reject write and raise error status.
                {
                    DriverErrorFired = true;
                    FaultTracker.WriteU32(snap, off, oldWord);
                    break;
                }
                case 4: // Write-disturb: target commits, neighbors corrupted.
                {
                    FaultTracker.WriteU32(snap, off, newWord);
                    uint seed = tracker.BuildFaultSeed(off);
                    foreach(int nOff in new[] { off - 4, off + 4 })
                    {
                        if(nOff < 0 || nOff > len - 4)
                        {
                            continue;
                        }
                        uint neighborWord = FaultTracker.ReadU32(snap, nOff);
                        uint disturbMask = FaultTracker.NextLcg(ref seed) & 0x11111111U;
                        uint disturbed = neighborWord & ~disturbMask;
                        FaultTracker.WriteU32(snap, nOff, disturbed);
                    }
                    break;
                }
                case 5: // Wear-leveling corruption.
                {
                    FaultTracker.WriteU32(snap, off, newWord);
                    int pageSize = Math.Max(4, PageSize);
                    int pageStart = (off / pageSize) * pageSize;
                    int wordsPerPage = Math.Max(1, pageSize / 4);
                    int errorCount = 2 + (int)Math.Min(10UL, TotalPageErases / 8UL);
                    uint seed = tracker.BuildFaultSeed(off);
                    for(int i = 0; i < errorCount; i++)
                    {
                        int idx = (int)(FaultTracker.NextLcg(ref seed) % (uint)wordsPerPage);
                        int tOff = pageStart + idx * 4;
                        if(tOff < 0 || tOff > len - 4)
                        {
                            continue;
                        }
                        uint word = FaultTracker.ReadU32(snap, tOff);
                        uint mask = FaultTracker.NextLcg(ref seed) & 0x01010101U;
                        if(mask == 0)
                        {
                            mask = 1U << (int)(FaultTracker.NextLcg(ref seed) % 32U);
                        }
                        uint aged = word & ~mask;
                        FaultTracker.WriteU32(snap, tOff, aged);
                    }
                    break;
                }
                default: // Power-loss mode (0): faulted word stays pre-write.
                    break;
            }
        }

        private void ApplyTornProgramAtOffset(byte[] snap, byte[] pre, byte[] post,
                                              int off, int len)
        {
            if(off < 0 || off > len - 4)
            {
                return;
            }
            var torn = FaultTracker.BuildFlashTornProgramValue(
                FaultTracker.ReadU32(pre, off), FaultTracker.ReadU32(post, off),
                4, EraseFill, TornWordMode, TornWordSeed, TotalWordWrites, off);
            FaultTracker.WriteU32(snap, off, (uint)torn);
        }

        // ---------------------------------------------------------------
        // Sector erase.
        // ---------------------------------------------------------------

        private void HandleErase(int sectorNum, ulong wearPc)
        {
            if(AnyFaultFired)
            {
                return;
            }

            if(sectorNum < 0 || sectorNum >= Sectors.Length)
            {
                return;
            }

            var sector = Sectors[sectorNum];
            if(Flash == null || sector.Offset + sector.Size > FlashSize)
            {
                return;
            }

            var pc = CurrentCpuPc();
            traceShadow = null;
            bool worn = Wear.RecordErase(sector.Offset, sector.Size, wearPc);

            if(tracker.RecordEraseAndCheckFault(sector.Offset, sector.Size, pc))
            {
                EraseFaultFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + sector.Offset);
                int halfSize = sector.Size / 2;

                if(EraseFaultMode == 1)
                {
                    // Multi-sector atomicity: partial target + neighbor bleed.
                    int quarterSize = Math.Max(1, sector.Size / 4);
                    EraseWithFill(Flash, sector.Offset, halfSize);
                    if(sectorNum + 1 < Sectors.Length)
                    {
                        var neighbor = Sectors[sectorNum + 1];
                        int neighborChunk = Math.Min(quarterSize, neighbor.Size);
                        if(neighbor.Offset + neighborChunk <= FlashSize)
                        {
                            EraseWithFill(Flash, neighbor.Offset, neighborChunk);
                        }
                    }
                }
                else
                {
                    var neutralMode = (TornWordMode ?? "fixed").Trim().ToLowerInvariant();
                    if(neutralMode != "fixed")
                    {
                        var previous = Flash.ReadBytes(sector.Offset, sector.Size);
                        var torn = FaultTracker.BuildFlashTornEraseSpan(
                            previous, sector.Offset, EraseFill, 4, neutralMode,
                            TornWordSeed, TotalPageErases);
                        Flash.WriteBytes(sector.Offset, torn, 0, torn.Length);
                    }
                    else
                    {
                    var tornMode = (MramTornWordMode ?? "half").Trim().ToLowerInvariant();
                    if(tornMode == "untouched")
                    {
                        // Power cut before erase took effect.
                    }
                    else if(tornMode == "erased" || tornMode == "programmed")
                    {
                        EraseWithFill(Flash, sector.Offset, sector.Size);
                    }
                    else if(tornMode == "corrupted")
                    {
                        var corrupted = tracker.BuildCorruptedErasedSpan(sector.Offset, sector.Size, EraseFill, 4);
                        Flash.WriteBytes(sector.Offset, corrupted, 0, corrupted.Length);
                    }
                    else
                    {
                        // Interrupted erase (half / half_retain): first half erased, second half untouched.
                        EraseWithFill(Flash, sector.Offset, halfSize);
                    }
                    }
                }

                FaultFlashSnapshot = Flash.ReadBytes(0, checked((int)FlashSize));
            }
            else if(worn)
            {
                var data = Wear.ErasedBytes(sector.Offset, sector.Size, EraseFill);
                Flash.WriteBytes(sector.Offset, data, 0, data.Length);
                RecordWearError();
            }
            else
            {
                EraseWithFill(Flash, sector.Offset, sector.Size);
            }
            if(Wear.FailureEnabled && OperationTiming == FlashTiming.Off)
            {
                programBuffer.RefreshRange(Flash, sector.Offset, sector.Size);
            }
        }

        // ---------------------------------------------------------------
        // Helpers.
        // ---------------------------------------------------------------

        private ulong CurrentCpuPc()
        {
            if(!machine.IsRegistered(this))
            {
                return 0UL;
            }
            ICPU cpu;
            var bus = machine.GetSystemBus(this);
            if(bus != null && bus.TryGetCurrentCPU(out cpu) && cpu != null)
            {
                return cpu.PC.RawValue;
            }
            return 0UL;
        }

        private void EraseWithFill(IMemory flash, long offset, int size)
        {
            if(size <= 0)
            {
                return;
            }
            var fillData = new byte[size];
            for(int i = 0; i < size; i++)
            {
                fillData[i] = EraseFill;
            }
            flash.WriteBytes(offset, fillData, 0, fillData.Length);
        }
    }
}
