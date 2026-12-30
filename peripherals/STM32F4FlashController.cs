// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0
//
// STM32F4 RCC + FLASH peripheral with program-operation tracking and fault
// injection.  API-compatible with NRF52NVMC so the generic sweep script
// (run_runtime_fault_sweep.resc) can use it via `sysbus.faultFlash`.
//
// Covers two STM32F4 register blocks in one peripheral:
//   RCC   (base + 0x000): clock control with auto-ready bits
//   FLASH (base + 0x400): flash interface registers
//
// Register at sysbus 0x40023800, size 0x420.
//
// Write tracking (shadow-based PG-transition scanning):
//   MappedMemory is registered at both 0x00000000 and 0x08000000.
//   CPU writes go directly to MappedMemory (fast execution via
//   IMappedSegment).  On each PG 1→0 transition, the controller
//   scans a shadow copy against the live flash to find the changed
//   byte(s).  Locality-based search gives O(1) in the common case
//   (sequential writes) and O(flash_size) worst case (sector boundary
//   crossing, happens ~6 times per swap).
//
// Erase tracking:
//   When FLASH_CR is written with SER+STRT, extracts the sector number from
//   SNB bits, looks up the sector geometry, and erases that region in the
//   backing MappedMemory.  Increments TotalPageErases.
//
// Fault injection:
//   FaultAtWordWrite / FaultAtPageErase arm write/erase faults.
//   Write fault modes: power_loss, bit_corruption, silent_write_failure,
//   write_rejection, write_disturb, wear_leveling_corruption, driver_error.
//   Erase fault modes: interrupted_erase, multi_sector_atomicity.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging.Profiling;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Peripherals.Memory;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    public class STM32F4FlashController : BasicDoubleWordPeripheral, IKnownSize, ITardigradeFaultInjectable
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
                if(operation.Busy || PgActive)
                {
                    throw new InvalidOperationException("Change flash timing while the controller is idle and PG is clear");
                }
                programBuffer.Invalidate();
                timing = value;
                // Install before firmware enters its first programming window. Renode
                // may already have translated the store following the MMIO write.
                UpdateMemoryAccessHook(!locked && NeedsCpuWriteHook);
            }
        }
        private readonly FlashProgramBuffer programBuffer = new FlashProgramBuffer();
        public FlashTimingCalibration TimingCalibration => operation.Calibration;
        private readonly FlashOperationTimer operation;

        private void ProgramStore(long offset, int width, ulong value, bool nativeStore, ulong pc)
        {
            if(nativeStore)
            {
                programBuffer.UndoStore(Flash, offset, width);
            }
            if(AnyFaultFired && FaultRequiresImmediateStop)
            {
                return;
            }
            if(operation.Busy)
            {
                return;
            }
            var data = FlashProgramBuffer.StoreBytes(value, width);
            if(!nativeStore && !PassthroughMode && !AnyFaultFired
                && TotalWordWrites + 1 == FaultAtWordWrite
                && WriteFaultMode == 0
                && Flash != null && FlashSize > 0)
            {
                int off = checked((int)offset);
                ulong oldValue = 0;
                for(int i = 0; i < width; i++)
                {
                    oldValue |= (ulong)programBuffer.ReadByte(off + i) << (i * 8);
                }
                programBuffer.Program(Flash, offset, data);
                if(flashShadow == null)
                {
                    flashShadow = Flash.ReadBytes(0, checked((int)FlashSize));
                }
                tracker.RecordWriteAndCheckFault(off, (uint)value, width);
                FaultFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + off);
                FaultFlashSnapshot = Flash.ReadBytes(0, checked((int)FlashSize));
                var torn = FaultTracker.BuildFlashTornProgramValue(
                    oldValue, value, width, EraseFill, TornWordMode,
                    TornWordSeed, TotalWordWrites, off);
                for(int i = 0; i < width; i++)
                {
                    var tornByte = (byte)(torn >> (i * 8));
                    Flash.WriteByte(off + i, tornByte);
                    flashShadow[off + i] = tornByte;
                    FaultFlashSnapshot[off + i] = tornByte;
                }
                programBuffer.RefreshIfPrepared(Flash);
                return;
            }
            operation.Start(OperationTiming == FlashTiming.Maximum ? 100UL : 16UL, () =>
            {
                if(Wear.FailureEnabled && Wear.RejectProgram(offset, width, pc))
                {
                    RecordWearError();
                    return;
                }
                programBuffer.Program(Flash, offset, data);
                if(!nativeStore)
                {
                    tracker.RecordWriteAndCheckFault(checked((int)offset), (uint)value, width);
                }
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

        public STM32F4FlashController(IMachine machine) : base(machine)
        {
            tracker.Bind(machine, this);
            operation = new FlashOperationTimer(this);
            DefineRegisters();
        }

        // Peripheral spans RCC (0x000) through FLASH (0x410+).
        public long Size => 0x420;

        // --- MappedMemory references (NRF52NVMC-compatible) ---

        public IMemory Flash { get; set; }
        public long FlashBaseAddress { get; set; } = 0x00000000;
        public long FlashSize { get; set; } = 0;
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
                UpdateMemoryAccessHook(!locked && NeedsCpuWriteHook);
            }
        }
        public bool FaultFired { get => tracker.FaultFired; set => tracker.FaultFired = value; }
        public bool DriverErrorFired { get => tracker.DriverErrorFired; set => tracker.DriverErrorFired = value; }
        public uint LastFaultAddress { get => tracker.LastFaultAddress; set => tracker.LastFaultAddress = value; }
        public ulong LastFaultPC { get => tracker.LastFaultPC; set => tracker.LastFaultPC = value; }
        public string LastFaultCallContext { get => tracker.LastFaultCallContext; set => tracker.LastFaultCallContext = value; }
        public RecoveryTraceTimes TraceTimes => tracker.TraceTimes;
        public string WriteCallContextToString() => tracker.WriteCallContextToString();
        public string EraseCallContextToString() => tracker.EraseCallContextToString();
        public void SetCallContextRanges(string spec) => tracker.SetCallContextRanges(spec);
        public void ClearCallContextRanges() => tracker.ClearCallContextRanges();
        public byte[] FaultFlashSnapshot { get => tracker.FaultFlashSnapshot; set => tracker.FaultFlashSnapshot = value; }

        // Kept for backward compatibility with .resc scripts (no-op).
        public int DiffLookahead { get; set; } = 32;

        public bool PerWriteAccurate => true;
        // Every traced path supplies its operation width explicitly: direct
        // interception records the requested byte/halfword/word, while the
        // shadow-diff path records an aligned reconstructed word.
        public bool WriteTraceWidthExplicit => true;

        public bool SkipShadowScan { get; set; }

        // Recovery boots already use the direct-write fast path here, so this
        // remains a defined no-op for interface consistency.
        public bool PassthroughMode { get; set; }

        // --- PG state ---

        public bool PgActive { get; private set; }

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

        public void CheckUnprogrammedCpuStore(long offset)
        {
            if(!WriteTraceEnabled || PgActive || !machine.IsRegistered(this)) return;
            if(machine.GetSystemBus(this).TryGetCurrentCPU(out var cpu) && cpu != null)
                throw new InvalidOperationException(string.Format(
                    "Cannot trace STM32F4FlashInterceptor store outside PG at 0x{0:X8}, pc 0x{1:X8}; use mapped flash for traced CPU stores",
                    FlashBaseAddress + offset, cpu.PC.RawValue));
        }

        public bool WriteTraceEnabled { get => tracker.WriteTraceEnabled; set { tracker.WriteTraceEnabled = value; UpdateMemoryAccessHook(PgActive); } }
        public int WriteTraceCount => tracker.WriteTraceCount;
        public int PersistentStoreCount => tracker.PersistentStoreCount;

        public string WriteTraceToString() => tracker.WriteTraceToString();

        public IEnumerable<Tuple<ulong, int, ulong, int, ulong, string>> DrainWriteTraceContexts()
            => tracker.DrainWriteTraceContexts();

        public void WriteTraceClear() => tracker.WriteTraceClear();

        public void InvalidateShadow()
        {
            programBuffer.RefreshIfPrepared(Flash);
            flashShadow = null;
            Array.Clear(localityCache, 0, LocalityCacheSize);
            localityCacheIdx = 0;
        }

        // Read-fault injection stubs.  STM32F4 uses MappedMemory for CPU
        // reads (fast path), so read-time interception is not possible.
        public bool ReadFaultEnabled { get; set; }
        public long ReadFaultAddress { get; set; } = -1;
        public uint ReadFaultSeed { get; set; }
        public int ReadFaultBitFlips { get; set; } = 1;
        public bool ReadFaultFired { get; set; }
        public ulong ReadFaultSkipCount { get; set; }
        public ulong ReadFaultTotalReads { get; set; }

        // ---------------------------------------------------------------
        // Direct write interception (called by STM32F4FlashInterceptor).
        // O(1) per write — no shadow scan needed.
        // Returns true if write should proceed, false if fault suppressed it.
        // ---------------------------------------------------------------

        public bool OnDirectFlashWrite(long offset, uint value)
        {
            return HandleDirectWrite(offset, 4, value);
        }

        public bool OnDirectFlashWriteHalf(long offset, ushort value)
        {
            return HandleDirectWrite(offset, 2, value);
        }

        public bool OnDirectFlashWriteByte(long offset, byte value)
        {
            return HandleDirectWrite(offset, 1, value);
        }

        private bool HandleDirectWrite(long offset, int width, uint value)
        {
            hadDirectWrite = true;
            if(OperationTiming != FlashTiming.Off)
            {
                ProgramStore(offset, width, value, false, Wear.FailureEnabled ? CurrentCpuPc() : 0UL);
                return false;
            }

            if(AnyFaultFired || Flash == null || FlashSize == 0)
            {
                return !FaultRequiresImmediateStop;
            }

            if(Wear.FailureEnabled && Wear.RejectProgram(offset, width, CurrentCpuPc()))
            {
                RecordWearError();
                return false;
            }

            // Preserve the actual operation in the trace.  In particular, a
            // byte/halfword write is not promoted to a merged aligned word:
            // callers need the byte offset, raw little-endian value, and
            // width to replay the same mutation.
            tracker.PendingPC = CurrentCpuPc();
            if(tracker.RecordWriteAndCheckFault(checked((int)offset), value, width))
            {
                if(WriteFaultMode != 0 && WriteFaultMode != 1 && WriteFaultMode != 3 && WriteFaultMode != 6)
                {
                    throw new ArgumentOutOfRangeException(nameof(WriteFaultMode), WriteFaultMode,
                        "Write fault mode is not implemented by the untimed direct-write path");
                }
                FaultFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + offset);

                int flashLen = checked((int)FlashSize);
                FaultFlashSnapshot = Flash.ReadBytes(0, flashLen);

                // Apply fault in snapshot and flash.
                if(WriteFaultMode == 0)
                {
                    ulong previous = 0;
                    for(int i = 0; i < width; i++)
                    {
                        previous |= (ulong)Flash.ReadBytes(offset + i, 1)[0] << (i * 8);
                    }
                    var torn = FaultTracker.BuildFlashTornProgramValue(
                        previous, value, width, EraseFill, TornWordMode,
                        TornWordSeed, TotalWordWrites, offset);
                    for(int i = 0; i < width; i++)
                    {
                        var byteOff = checked((int)offset) + i;
                        var tornByte = (byte)(torn >> (i * 8));
                        Flash.WriteByte(byteOff, tornByte);
                        FaultFlashSnapshot[byteOff] = tornByte;
                    }
                    // The interceptor must not apply the requested value after
                    // this controller has persisted the selected cut result.
                    return false;
                }
                else if(WriteFaultMode == 1)
                {
                    // Bit corruption: partial write (NOR flash physics).
                    uint seed = tracker.BuildFaultSeed((int)offset);
                    for(int i = 0; i < width; i++)
                    {
                        int byteOff = (int)offset + i;
                        byte oldByte = Flash.ReadBytes(byteOff, 1)[0];
                        byte newByte = (byte)((value >> (i * 8)) & 0xFF);
                        byte keepMask = (byte)(FaultTracker.NextLcg(ref seed) & 0xFF);
                        byte bitsToFlip = (byte)(oldByte & ~newByte);
                        byte actuallyFlipped = (byte)(bitsToFlip & keepMask);
                        byte corrupted = (byte)(oldByte & ~actuallyFlipped);
                        Flash.WriteByte(byteOff, corrupted);
                        FaultFlashSnapshot[byteOff] = corrupted;
                    }
                    return false;
                }
                else if(WriteFaultMode == 6)
                {
                    DriverErrorFired = true;
                    return false;
                }

                return false;
            }

            return true;
        }

        // --- Erase trace ---

        public bool EraseTraceEnabled { get => tracker.EraseTraceEnabled; set => tracker.EraseTraceEnabled = value; }
        public int EraseTraceCount => tracker.EraseTraceCount;

        public string EraseTraceToString() => tracker.EraseTraceToString();

        public void EraseTraceClear() => tracker.EraseTraceClear();

        // ---------------------------------------------------------------
        // Internals.
        // ---------------------------------------------------------------

        // FLASH CR state.
        private uint crValue = LOCK_BIT;
        private bool locked = true;
        private int keySequence = 0;

        // RCC register storage.
        private uint rccCr = RCC_CR_RESET;
        private uint rccPllCfgr;
        private uint rccCfgr;

        // Generic register storage for unhandled offsets.
        private readonly Dictionary<long, uint> genericStorage = new Dictionary<long, uint>();

        // Shadow copy for locality-based write detection.
        private byte[] flashShadow;

        // Multi-locality tracking: circular buffer of recent write offsets.
        // Handles swap-move which alternates writes between 2-3 distant regions.
        private const int LocalityCacheSize = 4;
        private readonly int[] localityCache = new int[LocalityCacheSize];
        private int localityCacheIdx;

        // Direct write tracking: set when interceptor handles a write during PG.
        private bool hadDirectWrite;

        // Pre-fault snapshot: captured on PG 0→1 when next write will be faulted.
        // Also supplies the fresh shadow for a traced fault target.
        private byte[] preFaultSnapshot;

        // CPU write range observed during the current PG=1 window.
        // Avoids scanning 2 MiB of flash when firmware writes 0xFF to an
        // already-erased byte (where no byte differs from flashShadow).
        private int pgWriteMinOffset = int.MaxValue;
        private int pgWriteMaxOffset = -1;
        private ulong pgLastWritePc;
        private string pgLastWriteContext;
        private readonly CpuMemoryAccessHook memoryAccessHooks = new CpuMemoryAccessHook();
        private bool memoryAccessHookInstalled;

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

        private ulong EffectiveWritePc()
        {
            return pgLastWritePc != 0 ? pgLastWritePc : CurrentCpuPc();
        }

        // FLASH_CR bit definitions.
        private const uint PG_BIT    = 1U << 0;
        private const uint SER_BIT   = 1U << 1;
        private const uint SNB_SHIFT = 3;
        // STM32F42x/43x use five SNB bits.  Bank-2 sectors 12-23 are
        // encoded as 16-27 in FLASH_CR (the logical sector plus four).
        private const uint SNB_MASK  = 0x1FU << 3;
        private const uint STRT_BIT  = 1U << 16;
        private const uint LOCK_BIT  = 1U << 31;
        private const uint PROGRAM_ERROR_BIT = 1U << 7;

        // FLASH unlock keys.
        private const uint KEY1 = 0x45670123U;
        private const uint KEY2 = 0xCDEF89ABU;

        // RCC_CR oscillator enable/ready pairs. Ready follows enable
        // immediately, including clearing when firmware disables a source.
        private const uint RCC_HSION   = 1U << 0;
        private const uint RCC_HSIRDY  = 1U << 1;
        private const uint RCC_HSEON   = 1U << 16;
        private const uint RCC_HSERDY  = 1U << 17;
        private const uint RCC_PLLON   = 1U << 24;
        private const uint RCC_PLLRDY  = 1U << 25;
        private const uint RCC_CR_READY_BITS = RCC_HSIRDY | RCC_HSERDY | RCC_PLLRDY;
        private const uint RCC_CR_RESET = RCC_HSION;

        // RCC_BDCR (offset 0x70): LSEON bit 0 → LSERDY bit 1.
        // RCC_CSR  (offset 0x74): LSION bit 0 → LSIRDY bit 1.
        private const uint RCC_LSEON  = 1U << 0;
        private const uint RCC_LSERDY = 1U << 1;
        private const uint RCC_LSION  = 1U << 0;
        private const uint RCC_LSIRDY = 1U << 1;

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
                // --- RCC registers ---
                case 0x000: return RccCrWithReadyBits();
                case 0x004: return rccPllCfgr;
                case 0x008:
                    uint sw = rccCfgr & 0x3U;
                    return (rccCfgr & ~0xCU) | (sw << 2);
                case 0x070:
                {
                    uint bdcr;
                    genericStorage.TryGetValue(offset, out bdcr);
                    if((bdcr & RCC_LSEON) != 0)
                        bdcr |= RCC_LSERDY;
                    return bdcr;
                }
                case 0x074:
                {
                    uint csr;
                    genericStorage.TryGetValue(offset, out csr);
                    if((csr & RCC_LSION) != 0)
                        csr |= RCC_LSIRDY;
                    return csr;
                }

                // --- FLASH registers (base + 0x400) ---
                case 0x400:
                    uint acrVal;
                    genericStorage.TryGetValue(offset, out acrVal);
                    return acrVal;
                case 0x404: return 0;         // KEYR: write-only
                case 0x40C: return wearStatus | (DriverErrorFired ? PROGRAM_ERROR_BIT : 0) | (operation.Busy ? (1U << 16) : 0);
                case 0x410: return crValue;   // CR

                default:
                    uint val;
                    genericStorage.TryGetValue(offset, out val);
                    return val;
            }
        }

        public override void WriteDoubleWord(long offset, uint value)
        {
            switch(offset)
            {
                // --- RCC registers ---
                case 0x000:
                    rccCr = value & ~RCC_CR_READY_BITS;
                    break;
                case 0x004:
                    rccPllCfgr = value;
                    break;
                case 0x008:
                    rccCfgr = value;
                    break;

                // --- FLASH registers ---
                case 0x400: // ACR
                    genericStorage[offset] = value;
                    break;
                case 0x404: // KEYR — unlock sequence
                    HandleKeyr(value);
                    break;
                case 0x40C: // SR — writes clear error flags
                    wearStatus &= ~value;
                    if((value & PROGRAM_ERROR_BIT) != 0)
                    {
                        DriverErrorFired = false;
                    }
                    break;
                case 0x410: // CR
                    HandleCr(value);
                    break;

                default:
                    genericStorage[offset] = value;
                    break;
            }
        }

        public override void Reset()
        {
            base.Reset();
            operation.Reset();
            programBuffer.Invalidate();
            tracker.Reset();
            wearStatus = 0;
            crValue = LOCK_BIT;
            locked = true;
            keySequence = 0;
            PgActive = false;
            rccCr = RCC_CR_RESET;
            rccPllCfgr = 0;
            rccCfgr = 0;
            genericStorage.Clear();
            flashShadow = null;
            preFaultSnapshot = null;
            pgWriteMinOffset = int.MaxValue;
            pgWriteMaxOffset = -1;
            pgLastWritePc = 0;
            pgLastWriteContext = null;
            memoryAccessHookInstalled = false;
            UpdateMemoryAccessHook(false);
            Array.Clear(localityCache, 0, LocalityCacheSize);
            localityCacheIdx = 0;
        }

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
            UpdateMemoryAccessHook(PgActive);
        }

        public void StopFirstReadObservation()
        {
            readObserver.Stop();
            UpdateMemoryAccessHook(PgActive);
        }

        private void UpdateMemoryAccessHook(bool enabled)
        {
            enabled |= WriteTraceEnabled;
            enabled |= !locked && NeedsCpuWriteHook;
            if(readObserver.Enabled && !readObserver.Observed && Flash != null && FlashSize > 0)
            {
                enabled = true;
            }
            if(timing != FlashTiming.Off && Flash != null && FlashSize > 0)
            {
                if(memoryAccessHookInstalled && !(readObserver.Enabled && !readObserver.Observed)) return;
                enabled = true;
            }
            if(!machine.IsRegistered(this))
            {
                memoryAccessHookInstalled = false;
                return;
            }
            var cpus = machine.GetSystemBus(this).GetCPUs().OfType<ICPUWithMemoryAccessHooks>();
            foreach(var cpu in cpus)
            {
                memoryAccessHooks.Set(cpu, enabled ? (MemoryAccessHook)OnCpuMemoryWrite : null,
                    (first, last) => CpuMemoryAccessHook.Overlaps(first, last, 0, (ulong)FlashSize)
                        || CpuMemoryAccessHook.Overlaps(first, last, (ulong)FlashBaseAddress, (ulong)FlashSize),
                    () => readObserver.Enabled && !readObserver.Observed);
            }
            memoryAccessHookInstalled = enabled;
        }

        private void OnCpuMemoryWrite(ulong pc, MemoryOperation operation, ulong virtualAddress,
                                      ulong physicalAddress, uint width, ulong value)
        {
            if(readObserver.Enabled && !readObserver.Observed && FlashSize > 0
               && (operation == MemoryOperation.MemoryRead
                   || operation == MemoryOperation.MemoryIORead
                   || operation == MemoryOperation.InsnFetch))
            {
                long rAddr = (long)virtualAddress;
                if(rAddr >= FlashBaseAddress && rAddr < FlashBaseAddress + FlashSize)
                {
                    long rOff = rAddr - FlashBaseAddress;
                    if(PersistentReadObserver.TryRecordMemoryAccessRead(
                           readObserver, machine, this, operation, pc, rOff, (ulong)rAddr, width))
                    {
                        if(!PgActive && timing == FlashTiming.Off)
                        {
                            UpdateMemoryAccessHook(false);
                        }
                    }
                }
                return;
            }
            if(operation != MemoryOperation.MemoryWrite || FlashSize <= 0)
            {
                return;
            }
            long addr = (long)physicalAddress;
            int off = -1;
            if(addr >= FlashBaseAddress && addr < FlashBaseAddress + FlashSize)
            {
                off = (int)(addr - FlashBaseAddress);
            }
            else if(addr >= 0 && addr < FlashSize)
            {
                off = (int)addr;
            }
            if(off >= 0 && !PgActive)
            {
                tracker.RecordPersistentStore(off, value, checked((int)width), pc, (ulong)(FlashBaseAddress + off));
                return;
            }
            if(off >= 0)
            {
                pgLastWritePc = pc;
                pgLastWriteContext = tracker.ShouldCaptureCallContext(off, (int)Math.Max(1U, width))
                    ? tracker.CaptureCallContext(pc)
                    : null;
                if(off <= FlashSize - width)
                {
                    if(OperationTiming != FlashTiming.Off)
                    {
                        ProgramStore(off, (int)width, value, true, pc);
                    }
                    else if(Wear.FailureEnabled)
                    {
                        FilterWearStore(off, (int)width, value, pc);
                    }
                }
                if(off < pgWriteMinOffset)
                {
                    pgWriteMinOffset = off;
                }
                int endOff = off + (int)Math.Max(1U, width);
                if(endOff > pgWriteMaxOffset)
                {
                    pgWriteMaxOffset = endOff;
                }
            }
        }

        private uint RccCrWithReadyBits()
        {
            uint value = rccCr & ~RCC_CR_READY_BITS;
            if((rccCr & RCC_HSION) != 0)
                value |= RCC_HSIRDY;
            if((rccCr & RCC_HSEON) != 0)
                value |= RCC_HSERDY;
            if((rccCr & RCC_PLLON) != 0)
                value |= RCC_PLLRDY;
            return value;
        }

        // ---------------------------------------------------------------
        // FLASH register handlers.
        // ---------------------------------------------------------------

        private bool NeedsCpuWriteHook =>
            !PassthroughMode && (!SkipShadowScan || WriteTraceEnabled
                || (!AnyFaultFired && FaultAtWordWrite != ulong.MaxValue
                    && TotalWordWrites < FaultAtWordWrite));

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
                UpdateMemoryAccessHook(NeedsCpuWriteHook);
            }
            else
            {
                keySequence = 0;
            }
        }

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
                if(PgActive)
                {
                    PgActive = false;
                    HandlePgDeactivation();
                    hadDirectWrite = false;
                }
                UpdateMemoryAccessHook(false);
                return;
            }

            if(locked)
            {
                return;
            }

            bool wasPgActive = PgActive;
            crValue = newCr;
            PgActive = (newCr & PG_BIT) != 0;

            // PG 0→1: entering programming mode.
            if(!wasPgActive && PgActive)
            {
                hadDirectWrite = false;
                pgWriteMinOffset = int.MaxValue;
                pgWriteMaxOffset = -1;
                pgLastWritePc = 0;
                pgLastWriteContext = null;
                bool faultTargetWrite = !AnyFaultFired
                    && Flash != null && FlashSize > 0
                    && TotalWordWrites + 1 == FaultAtWordWrite;
                if(OperationTiming != FlashTiming.Off || Wear.FailureEnabled)
                {
                    programBuffer.Prepare(Flash, FlashSize);
                }
                if(OperationTiming != FlashTiming.Off || Wear.FailureEnabled || NeedsCpuWriteHook || faultTargetWrite)
                {
                    if(!memoryAccessHookInstalled)
                    {
                        UpdateMemoryAccessHook(true);
                    }
                }
                else if(memoryAccessHookInstalled)
                {
                    UpdateMemoryAccessHook(false);
                }

                // Trace mode needs a pre-write shadow so the first PG
                // transition can be located.  Without this, the lazy shadow
                // initialization in HandlePgDeactivation observes the
                // already-modified flash and loses the first trace event.
                if(WriteTraceEnabled && flashShadow == null && !faultTargetWrite
                   && Flash != null && FlashSize > 0)
                {
                    flashShadow = Flash.ReadBytes(0, checked((int)FlashSize));
                }

                // Fault targets need a fresh pre-state with either trace setting.
                // Ordinary traced programs retain their shared shadow.
                if(faultTargetWrite)
                {
                    preFaultSnapshot = Flash.ReadBytes(0, checked((int)FlashSize));
                    flashShadow = preFaultSnapshot;
                }
            }

            // PG 1→0: a write just completed — scan for it.
            if(wasPgActive && !PgActive)
            {
                HandlePgDeactivation();
            }

            // Detect SER + STRT for erase.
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
        // PG-transition write detection.
        // ---------------------------------------------------------------

        private void HandlePgDeactivation()
        {
            if(AnyFaultFired || Flash == null || FlashSize == 0)
            {
                return;
            }

            // If the interceptor already tracked this write directly, skip scan.
            if(hadDirectWrite)
            {
                hadDirectWrite = false;
                return;
            }

            // Fast path: just count PG transitions without scanning flash.
            // Each PG deactivation is one program operation on STM32F4.
            var writePc = EffectiveWritePc();
            tracker.PendingCallContext = pgLastWriteContext;
            if(SkipShadowScan && !WriteTraceEnabled)
            {
                if(tracker.IncrementWriteCount(writePc))
                {
                    FaultFired = true;
                    HandleSkipScanFault();
                }

                return;
            }

            // Lazy-init shadow on first PG use.
            int flashLen = checked((int)FlashSize);
            if(flashShadow == null)
            {
                flashShadow = Flash.ReadBytes(0, flashLen);
            }

            // Find the changed byte using locality-based search.
            int changedOffset = FindChangedByte(flashLen);
            if(changedOffset < 0)
            {
                // Monitor programs have no store address when the diff is empty.
                // They still occupy one PG operation, including in trace mode.
                if(tracker.IncrementWriteCount(writePc))
                {
                    FaultFired = true;
                    HandleSkipScanFault();
                }
                return;
            }

            // Promote to word-aligned for trace recording.
            int aligned = changedOffset & ~3;
            uint oldWord = FaultTracker.ReadU32(flashShadow, aligned);
            var wordBytes = Flash.ReadBytes(aligned, 4);
            uint wordValue = FaultTracker.ReadU32(wordBytes, 0);

            // STM32F4 PG operations are one aligned 32-bit program word.
            // Keep the complete word synchronized so a later PG transition
            // does not rediscover bytes from this event as changed.
            for(int i = 0; i < 4; i++)
            {
                flashShadow[aligned + i] = wordBytes[i];
            }

            tracker.PendingPC = writePc;
            if(tracker.RecordWriteAndCheckFault(aligned, wordValue, 4))
            {
                FaultFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + aligned);

                // Snapshot current flash (post-write).
                FaultFlashSnapshot = Flash.ReadBytes(0, flashLen);

                // Apply the fault.
                ApplyWriteFault(aligned, oldWord, wordValue);
            }
        }

        // Fault handling for SkipShadowScan mode.  Extracted to its own
        // method to avoid C# local-variable shadowing errors.
        private void HandleSkipScanFault()
        {
            int len = checked((int)FlashSize);
            if(WriteFaultMode == 6)
            {
                DriverErrorFired = true;
            }

            if(preFaultSnapshot != null)
            {
                byte[] preSnap = preFaultSnapshot;
                preFaultSnapshot = null;
                flashShadow = preSnap;
                int off = FindChangedByte(len);

                if(off >= 0)
                {
                    int aligned = off & ~3;
                    uint oldWord = FaultTracker.ReadU32(preSnap, aligned);
                    uint curWord = FaultTracker.ReadU32(Flash.ReadBytes(aligned, 4), 0);
                    LastFaultAddress = (uint)(FlashBaseAddress + aligned);
                    FaultFlashSnapshot = Flash.ReadBytes(0, len);
                    ApplyWriteFault(aligned, oldWord, curWord);
                    flashShadow = null;
                }
                else
                {
                    flashShadow = null;
                    LastFaultAddress = 0;
                    FaultFlashSnapshot = Flash.ReadBytes(0, len);
                }
            }
            else
            {
                LastFaultAddress = 0;
                FaultFlashSnapshot = Flash.ReadBytes(0, len);
            }
        }

        private int FindChangedByte(int flashLen)
        {
            if(pgWriteMaxOffset >= 0 && pgWriteMinOffset < flashLen)
            {
                int lo = Math.Max(0, pgWriteMinOffset & ~3);
                int hi = Math.Min(flashLen, (pgWriteMaxOffset + 3) & ~3);
                int len = hi - lo;
                if(len > 0)
                {
                    var data = Flash.ReadBytes(lo, len);
                    for(int i = 0; i < len; i++)
                    {
                        if(data[i] != flashShadow[lo + i])
                        {
                            int found = lo + i;
                            localityCache[localityCacheIdx] = found + 1;
                            localityCacheIdx = (localityCacheIdx + 1) % LocalityCacheSize;
                            return found;
                        }
                    }
                    // A store identifies the program even if no bits changed.
                    return pgWriteMinOffset;
                }
            }

            const int window = 128;

            // Check all cached locality windows first.
            for(int c = 0; c < LocalityCacheSize; c++)
            {
                int start = Math.Max(0, Math.Min(localityCache[c], flashLen - 1));
                int lo = Math.Max(0, start - 4);
                int hi = Math.Min(flashLen, start + window);
                int chunkLen = hi - lo;
                if(chunkLen <= 0) continue;

                var chunk = Flash.ReadBytes(lo, chunkLen);
                for(int i = 0; i < chunkLen; i++)
                {
                    if(chunk[i] != flashShadow[lo + i])
                    {
                        int found = lo + i;
                        localityCache[localityCacheIdx] = found + 1;
                        localityCacheIdx = (localityCacheIdx + 1) % LocalityCacheSize;
                        return found;
                    }
                }
            }

            // Fall back to scanning the full flash in chunks.
            int chunkSize = 1024;
            for(int baseOff = 0; baseOff < flashLen; baseOff += chunkSize)
            {
                int len = Math.Min(chunkSize, flashLen - baseOff);
                var data = Flash.ReadBytes(baseOff, len);
                for(int i = 0; i < len; i++)
                {
                    if(data[i] != flashShadow[baseOff + i])
                    {
                        int found = baseOff + i;
                        localityCache[localityCacheIdx] = found + 1;
                        localityCacheIdx = (localityCacheIdx + 1) % LocalityCacheSize;
                        return found;
                    }
                }
            }

            return -1;
        }

        // ---------------------------------------------------------------
        // Write fault application (post-write, must undo or modify).
        // ---------------------------------------------------------------

        private void WriteWordToFlashAndSnapshots(int alignedOffset, uint word)
        {
            var bytes = new byte[4];
            FaultTracker.WriteU32(bytes, 0, word);
            Flash.WriteBytes(alignedOffset, bytes, 0, 4);
            if(flashShadow != null && alignedOffset >= 0 && alignedOffset <= flashShadow.Length - 4)
            {
                FaultTracker.WriteU32(flashShadow, alignedOffset, word);
            }
            if(FaultFlashSnapshot != null && alignedOffset >= 0 && alignedOffset <= FaultFlashSnapshot.Length - 4)
            {
                FaultTracker.WriteU32(FaultFlashSnapshot, alignedOffset, word);
            }
        }

        private void ApplyWriteFault(int alignedOffset, uint oldWord, uint newWord)
        {
            switch(WriteFaultMode)
            {
                case 0: // Power-loss: undo or tear the aligned 32-bit word write.
                {
                    var torn = (uint)FaultTracker.BuildFlashTornProgramValue(
                        oldWord, newWord, 4, EraseFill, TornWordMode,
                        TornWordSeed, TotalWordWrites, alignedOffset);
                    WriteWordToFlashAndSnapshots(alignedOffset, torn);
                    break;
                }
                case 1: // Bit corruption: partial write.
                {
                    uint seed = tracker.BuildFaultSeed(alignedOffset);
                    uint keepMask = FaultTracker.NextLcg(ref seed);
                    uint bitsToFlip = oldWord & ~newWord;
                    uint actuallyFlipped = bitsToFlip & keepMask;
                    uint corrupted = oldWord & ~actuallyFlipped;
                    WriteWordToFlashAndSnapshots(alignedOffset, corrupted);
                    break;
                }
                case 2: // Silent write failure.
                {
                    uint silentVal = ((TotalWordWrites & 1UL) == 0UL) ? 0xFFFFFFFFU : 0x00000000U;
                    WriteWordToFlashAndSnapshots(alignedOffset, silentVal);
                    break;
                }
                case 3: // Write rejection: undo the write.
                {
                    WriteWordToFlashAndSnapshots(alignedOffset, oldWord);
                    break;
                }
                case 6: // Driver error: reject write and set SR error bit.
                {
                    DriverErrorFired = true;
                    WriteWordToFlashAndSnapshots(alignedOffset, oldWord);
                    break;
                }
                case 4: // Write-disturb: keep write, corrupt neighbors.
                {
                    uint seed = tracker.BuildFaultSeed(alignedOffset);
                    foreach(int nOff in new[] { alignedOffset - 4, alignedOffset + 4 })
                    {
                        if(nOff < 0 || FaultFlashSnapshot == null || nOff > FaultFlashSnapshot.Length - 4)
                        {
                            continue;
                        }
                        uint nb = FaultTracker.ReadU32(FaultFlashSnapshot, nOff);
                        uint disturbMask = FaultTracker.NextLcg(ref seed) & 0x11111111U;
                        uint disturbed = nb & ~disturbMask;
                        WriteWordToFlashAndSnapshots(nOff, disturbed);
                    }
                    break;
                }
                default: // Power-loss fallback.
                {
                    WriteWordToFlashAndSnapshots(alignedOffset, oldWord);
                    break;
                }
            }
            programBuffer.RefreshIfPrepared(Flash);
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
            bool worn = Wear.RecordErase(sector.Offset, sector.Size, wearPc);

            if(tracker.RecordEraseAndCheckFault(sector.Offset, sector.Size, pc))
            {
                EraseFaultFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + sector.Offset);
                int halfSize = sector.Size / 2;

                if(EraseFaultMode == 1)
                {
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

            // Update shadow after erase.
            if(flashShadow != null)
            {
                var updated = Flash.ReadBytes(sector.Offset, sector.Size);
                var copyLen = Math.Min(updated.Length, Math.Max(0, flashShadow.Length - (int)sector.Offset));
                if(copyLen > 0)
                {
                    Array.Copy(updated, 0, flashShadow, (int)sector.Offset, copyLen);
                }
            }
        }

        // ---------------------------------------------------------------
        // Helpers.
        // ---------------------------------------------------------------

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


        // ---------------------------------------------------------------
        // Register definitions.
        // ---------------------------------------------------------------

        private void DefineRegisters()
        {
        }
    }
}
