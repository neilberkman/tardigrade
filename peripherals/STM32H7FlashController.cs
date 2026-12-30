// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0
//
// STM32H7 FLASH controller for tardigrade fault injection.
//
// This controller keeps the STM32H7 register/lock/programming model close to
// Renode's built-in MTD.STM32H7_FlashController, but also exposes the same
// fault-injection API as the repo's other fast-path controllers:
//   - TotalWordWrites / FaultAtWordWrite / FaultFired
//   - TotalPageErases / FaultAtPageErase / EraseFaultFired
//   - WriteTrace / EraseTrace export
//   - Flash / FlashBaseAddress / FlashSize / PageSize / EraseFill
//
// Unlike STM32F4, H7 uses two flash banks and a 32-byte programming buffer.
// The CPU memory-access hook includes the written value, so we can track the
// actual programmed words directly without shadow diffing.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Exceptions;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Logging.Profiling;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Peripherals.Memory;
using Antmicro.Renode.Peripherals.MTD;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    [AllowedTranslations(AllowedTranslation.ByteToDoubleWord | AllowedTranslation.WordToDoubleWord)]
    public class STM32H7FlashController : STM32_FlashController, IKnownSize, ITardigradeFaultInjectable
    {
        private FlashTiming timing;
        public FlashTimingCalibration TimingCalibration { get; } = new FlashTimingCalibration();
        public FlashTiming OperationTiming
        {
            get => timing;
            set
            {
                if(timing == value)
                {
                    return;
                }
                if(banks.Any(bank => bank.WriteEnabled || bank.Timing.Busy))
                {
                    throw new InvalidOperationException("Change flash timing while both banks are idle and PG is clear");
                }
                foreach(var bank in banks)
                {
                    bank.Timing.Reset();
                }
                timing = value;
                // Install before firmware enters its first programming window. Renode
                // may already have translated the store following the MMIO write.
                UpdateMemoryProgramHooks(banks.Any(bank => bank.WriteEnabled));
            }
        }

        private readonly FaultTracker tracker = new FaultTracker();

        public STM32H7FlashController(IMachine machine, MappedMemory flash1, MappedMemory flash2) : base(machine)
        {
            this.flash1 = flash1;
            this.flash2 = flash2;
            flash1Size = flash1.Size;
            Flash = new DualBankFlashView(machine, flash1, flash2);

            banks = new Bank[NrOfBanks]
            {
                new Bank(this, 1, flash1, 0),
                new Bank(this, 2, flash2, flash1Size),
            };

            optionControlLock = new LockRegister(this, nameof(optionControlLock), OptionControlKey);

            FlashBaseAddress = 0x08000000;
            FlashSize = flash1.Size + flash2.Size;
            PageSize = Bank.SectorSize;
            EraseFill = 0xFF;
            tracker.Bind(machine, this);

            DefineRegisters();
            Reset();
        }

        public override void Reset()
        {
            base.Reset();
            UpdateMemoryProgramHooks(false);
            foreach(var bank in banks)
            {
                bank.Reset();
            }
            optionControlLock.Reset();
            optionStatusCurrentValue = 0;
            tracker.Reset();
            flashShadow = null;
            ProgramCurrentValues();
        }

        private Bank ControlBank(long offset)
        {
            switch((Registers)offset)
            {
                case Registers.ControlBank1: return banks[0];
                case Registers.ControlBank2: return banks[1];
                default: return null;
            }
        }

        public override uint ReadDoubleWord(long offset)
        {
            uint value = base.ReadDoubleWord(offset);
            var bank = OperationTiming == FlashTiming.Off ? null : ControlBank(offset);
            return bank == null ? value : (value & ~0x30U) | (bank.Parallelism << 4);
        }

        public override void WriteDoubleWord(long offset, uint value)
        {
            if(optionControlLock.IsLocked && IsOffsetToProgramRegister(offset))
            {
                this.Log(LogLevel.Warning, "Attempted to write to a program register ({0}) while OPTLOCK bit is set. Ignoring", Enum.GetName(typeof(Registers), (Registers)offset));
                return;
            }
            var bank = OperationTiming == FlashTiming.Off ? null : ControlBank(offset);
            if(bank != null)
            {
                if(bank.Timing.Busy)
                {
                    return;
                }
                bank.Parallelism = (value >> 4) & 3;
            }
            base.WriteDoubleWord(offset, value);
        }

        public GPIO IRQ { get; } = new GPIO();

        public long Size => 0x1000;

        public DualBankFlashView Flash { get; }

        IMemory ITardigradeFaultInjectable.Flash => Flash;

        public long FlashBaseAddress { get; set; }

        public long FlashSize { get; set; }

        public int PageSize { get; set; }

        public byte EraseFill { get; set; }

        public ulong TotalWordWrites { get => tracker.TotalWordWrites; set => tracker.TotalWordWrites = value; }

        public ulong FaultAtWordWrite { get => tracker.FaultAtWordWrite; set => tracker.FaultAtWordWrite = value; }

        public bool FaultFired { get => tracker.FaultFired; set => tracker.FaultFired = value; }
        public bool DriverErrorFired { get => tracker.DriverErrorFired; set => tracker.DriverErrorFired = value; }

        public FlashWear Wear => tracker.Wear;

        public ulong TotalPageErases { get => tracker.TotalPageErases; set => tracker.TotalPageErases = value; }

        public ulong FaultAtPageErase { get => tracker.FaultAtPageErase; set => tracker.FaultAtPageErase = value; }

        public bool EraseFaultFired { get => tracker.EraseFaultFired; set => tracker.EraseFaultFired = value; }

        public bool AnyFaultFired => tracker.AnyFaultFired;
        public bool FaultRequiresImmediateStop => tracker.FaultRequiresImmediateStop;

        public uint LastFaultAddress { get => tracker.LastFaultAddress; set => tracker.LastFaultAddress = value; }

        public ulong LastFaultPC { get => tracker.LastFaultPC; set => tracker.LastFaultPC = value; }
        public string LastFaultCallContext { get => tracker.LastFaultCallContext; set => tracker.LastFaultCallContext = value; }
        public RecoveryTraceTimes TraceTimes => tracker.TraceTimes;
        public string WriteCallContextToString() => tracker.WriteCallContextToString();
        public string EraseCallContextToString() => tracker.EraseCallContextToString();
        public void SetCallContextRanges(string spec) => tracker.SetCallContextRanges(spec);
        public void ClearCallContextRanges() => tracker.ClearCallContextRanges();

        public byte[] FaultFlashSnapshot { get => tracker.FaultFlashSnapshot; set => tracker.FaultFlashSnapshot = value; }

        public int DiffLookahead { get; set; } = 32;

        public bool PerWriteAccurate => true;

        public bool SkipShadowScan { get; set; }

        public bool PassthroughMode { get; set; }

        public int WriteFaultMode { get => tracker.WriteFaultMode; set => tracker.WriteFaultMode = value; }

        public int EraseFaultMode { get => tracker.EraseFaultMode; set => tracker.EraseFaultMode = value; }

        public uint CorruptionSeed { get => tracker.CorruptionSeed; set => tracker.CorruptionSeed = value; }

        public string MramTornWordMode { get => tracker.MramTornWordMode; set => tracker.MramTornWordMode = value; }

        public uint MramTornWordSeed { get => tracker.MramTornWordSeed; set => tracker.MramTornWordSeed = value; }

        public string TornWordMode { get => tracker.TornWordMode; set => tracker.TornWordMode = value; }

        public uint TornWordSeed { get => tracker.TornWordSeed; set => tracker.TornWordSeed = value; }

        public bool PreserveCountersAcrossReset { get => tracker.PreserveCountersAcrossReset; set => tracker.PreserveCountersAcrossReset = value; }

        public bool WriteTraceEnabled { get => tracker.WriteTraceEnabled; set { tracker.WriteTraceEnabled = value; UpdateMemoryProgramHooks(banks.Any(bank => bank.WriteEnabled)); } }

        public bool MemoryProgramHookInstalled => memoryProgramHooksInstalled;

        public int WriteTraceCount => tracker.WriteTraceCount;
        public int PersistentStoreCount => tracker.PersistentStoreCount;

        public string WriteTraceToString() => tracker.WriteTraceToString();

        public IEnumerable<Tuple<ulong, int, ulong, int, ulong, string>> DrainWriteTraceContexts()
            => tracker.DrainWriteTraceContexts();

        public void WriteTraceClear() => tracker.WriteTraceClear();

        // Every trace row carries the canonical aligned post-state dword used
        // by the word-granular fault model, including narrow accesses.
        public bool WriteTraceWidthExplicit => true;

        public bool EraseTraceEnabled { get => tracker.EraseTraceEnabled; set => tracker.EraseTraceEnabled = value; }

        public int EraseTraceCount => tracker.EraseTraceCount;

        public string EraseTraceToString() => tracker.EraseTraceToString();

        public void EraseTraceClear() => tracker.EraseTraceClear();

        public void InvalidateShadow()
        {
            foreach(var bank in banks)
            {
                bank.Timing.RefreshCommittedBytes();
            }
            flashShadow = null;
        }

        // Read-fault injection stubs (fast-path: CPU reads bypass controller).
        public bool ReadFaultEnabled { get; set; }
        public long ReadFaultAddress { get; set; } = -1;
        public uint ReadFaultSeed { get; set; }
        public int ReadFaultBitFlips { get; set; } = 1;
        public bool ReadFaultFired { get; set; }
        public ulong ReadFaultSkipCount { get; set; }
        public ulong ReadFaultTotalReads { get; set; }

        private void DefineRegisters()
        {
            Registers.AccessControl.Define(this, 0x37)
                .WithValueField(0, 4, name: "LATENCY")
                .WithValueField(4, 2, name: "WRHIGHFREQ")
                .WithReservedBits(6, 26);

            Registers.OptionKey.Define(this)
                .WithValueField(0, 32, FieldMode.Write, name: "FLASH_OPTKEYR",
                    writeCallback: (_, value) => optionControlLock.ConsumeValue((uint)value));

            Registers.OptionControl.Define(this, 0x1)
                .WithFlag(0, FieldMode.Read | FieldMode.Set, name: "OPTLOCK", valueProviderCallback: _ => optionControlLock.IsLocked,
                    changeCallback: (_, value) =>
                    {
                        if(value)
                        {
                            optionControlLock.Lock();
                        }
                    })
                .WithFlag(1, FieldMode.Write, name: "OPTSTART", writeCallback: (_, value) =>
                    {
                        if(!value)
                        {
                            return;
                        }

                        if(optionControlLock.IsLocked)
                        {
                            this.Log(LogLevel.Warning, "Trying to start option byte change operation while the controller is locked. Ignoring");
                            return;
                        }

                        ProgramCurrentValues();
                    })
                .WithReservedBits(2, 2)
                .WithFlag(4, name: "MER",
                        valueProviderCallback: _ => false,
                        writeCallback: (_, val) => { if(val) MassErase(); })
                .WithReservedBits(5, 25)
                .WithTaggedFlag("OPTCHANGEERRIE", 30)
                .WithTaggedFlag("SWAP_BANK", 31);

            Registers.OptionStatusCurrent.Define(this)
                .WithValueField(0, 32, FieldMode.Read, name: "FLASH_OPTSR_CUR", valueProviderCallback: _ => optionStatusCurrentValue);

            Registers.OptionStatusProgram.Define(this, 0x406AAF0, false)
                .WithValueField(0, 32, out optionStatusProgramRegister, name: "FLASH_OPTSR_PRG", softResettable: false);

            foreach(var bank in banks)
            {
                bank.DefineRegisters();
            }
        }

        private void TriggerError(int bankId, Error error)
        {
            if(bankId < 1 || bankId > NrOfBanks)
            {
                throw new RecoverableException($"Bank ID must be in range [1, {NrOfBanks}]. Ignoring operation.");
            }

            banks[bankId - 1].TriggerError(error);
        }

        private void UpdateInterrupts()
        {
            var irqStatus = banks.Any(bank => bank.IrqStatus);
            this.DebugLog("Set IRQ: {0}", irqStatus);
            IRQ.Set(irqStatus);
        }

        private void ProgramCurrentValues()
        {
            optionStatusCurrentValue = (uint)optionStatusProgramRegister.Value;
            foreach(var bank in banks)
            {
                bank.ProgramCurrentValues();
            }
        }

        private bool IsOffsetToProgramRegister(long offset)
        {
            switch((Registers)offset)
            {
            case Registers.ProtectionAddressProgramBank1:
            case Registers.ProtectionAddressProgramBank2:
            case Registers.BootAddressProgram:
            case Registers.OptionStatusProgram:
            case Registers.SecureAddressProgramBank1:
            case Registers.SecureAddressProgramBank2:
            case Registers.WriteSectorProtectionProgramBank1:
            case Registers.WriteSectorProtectionProgramBank2:
                return true;
            default:
                return false;
            }
        }

        private void MassErase()
        {
            foreach(var bank in banks)
            {
                bank.HandleMassErase();
            }
        }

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
            UpdateMemoryProgramHooks(banks.Any(bank => bank.WriteEnabled));
        }

        public void StopFirstReadObservation()
        {
            readObserver.Stop();
            UpdateMemoryProgramHooks(banks.Any(bank => bank.WriteEnabled));
        }

        private void OnMemoryProgramWrite(ulong pc, MemoryOperation operation, ulong virtualAddress, ulong physicalAddress, uint width, ulong value)
        {
            if(readObserver.Enabled && !readObserver.Observed && FlashSize > 0
               && (operation == MemoryOperation.MemoryRead
                   || operation == MemoryOperation.MemoryIORead
                   || operation == MemoryOperation.InsnFetch))
            {
                var rAddr = (long)virtualAddress;
                if(rAddr >= FlashBaseAddress && rAddr < FlashBaseAddress + FlashSize)
                {
                    var rOff = rAddr - FlashBaseAddress;
                    if(PersistentReadObserver.TryRecordMemoryAccessRead(
                           readObserver, machine, this, operation, pc, rOff, (ulong)rAddr, width))
                    {
                        if(!banks.Any(bank => bank.WriteEnabled) && timing == FlashTiming.Off)
                        {
                            UpdateMemoryProgramHooks(false);
                        }
                    }
                }
                return;
            }
            if(operation != MemoryOperation.MemoryWrite)
            {
                return;
            }

            // Fast-path: skip expensive sysbus lookup for addresses outside flash.
            // This hook fires on EVERY CPU memory write (stack, RAM, MMIO, etc.).
            // Without this check, WhatIsAt() dominates emulation time during OTA.
            var addr = (long)physicalAddress;
            if(addr < FlashBaseAddress || addr >= FlashBaseAddress + FlashSize)
            {
                return;
            }

            if(!TryResolveFlashBank(addr, out var bank, out var localOffset))
            {
                return;
            }
            if(!bank.WriteEnabled)
            {
                tracker.RecordPersistentStore(checked((int)(addr - FlashBaseAddress)), value, checked((int)width), pc, (ulong)addr);
            }
            // Tracing alone records stores; bank handling requires a PG, timing
            // or pending read-observation reason that also installs the untraced hook.
            var observePrograms = banks.Any(b => b.WriteEnabled) || timing != FlashTiming.Off
                || (readObserver.Enabled && !readObserver.Observed);
            if(observePrograms && (timing == FlashTiming.Off || bank.WriteEnabled))
            {
                bank.HandleMemoryProgramWrite(localOffset, width, value, pc);
            }
        }

        private void UpdateMemoryProgramHooks(bool enabled)
        {
            enabled |= WriteTraceEnabled || timing != FlashTiming.Off || (readObserver.Enabled && !readObserver.Observed);
            if(memoryProgramHooksInstalled == enabled && !(readObserver.Enabled && !readObserver.Observed))
            {
                return;
            }
            if(!machine.IsRegistered(this) || !machine.IsRegistered(flash1) || !machine.IsRegistered(flash2))
            {
                memoryProgramHooksInstalled = false;
                return;
            }

            var cpus = machine.GetSystemBus(this).GetCPUs().OfType<ICPUWithMemoryAccessHooks>();
            foreach(var cpu in cpus)
            {
                memoryAccessHooks.Set(cpu, enabled ? (MemoryAccessHook)OnMemoryProgramWrite : null,
                    (first, last) => CpuMemoryAccessHook.Overlaps(first, last, (ulong)FlashBaseAddress, (ulong)FlashSize),
                    () => readObserver.Enabled && !readObserver.Observed);
            }
            memoryProgramHooksInstalled = enabled;
        }

        private ulong HandleTrackedWrite(Bank bank, long localOffset, uint width, ulong value, ulong pc = 0)
        {
            var writePc = pc != 0 ? pc : CurrentCpuPc();
            if(PassthroughMode)
            {
                if(AnyFaultFired || width == 0)
                {
                    return ReadCurrentValue(bank, localOffset, width);
                }

                var passthroughByteCount = (int)width;
                var passthroughCombinedOffset = bank.CombinedBaseOffset + localOffset;
                var passthroughCursor = 0;
                while(passthroughCursor < passthroughByteCount)
                {
                    var chunkOffset = passthroughCombinedOffset + passthroughCursor;
                    var alignedOffset = chunkOffset & ~3L;
                    var inWordOffset = (int)(chunkOffset - alignedOffset);
                    var bytesInWord = Math.Min(4 - inWordOffset, passthroughByteCount - passthroughCursor);
                    tracker.IncrementWriteCount(writePc);
                    passthroughCursor += bytesInWord;
                }
                return value;
            }

            EnsureShadow();

            if(AnyFaultFired)
            {
                return ReadCurrentValue(bank, localOffset, width);
            }

            if(width == 0)
            {
                return value;
            }

            var byteCount = (int)width;
            var combinedOffset = bank.CombinedBaseOffset + localOffset;

            var cursor = 0;
            while(cursor < byteCount)
            {
                var chunkOffset = combinedOffset + cursor;
                var alignedOffset = chunkOffset & ~3L;
                var inWordOffset = (int)(chunkOffset - alignedOffset);
                var bytesInWord = Math.Min(4 - inWordOffset, byteCount - cursor);

                var oldWord = ReadWordFromShadow(alignedOffset);
                var newWord = OverlayWriteChunk(oldWord, value, cursor, inWordOffset, bytesInWord);

                // Fault application and LastFaultAddress operate on the
                // containing aligned word.  Record that same canonical
                // post-state dword so trace replay has exactly the granularity
                // used by the fault model, including for narrow accesses.
                var traceOffset = (int)alignedOffset;
                var traceValue = newWord;
                var traceWidth = 4;

                if(tracker.RecordWriteAndCheckFault(traceOffset, traceValue, traceWidth, writePc))
                {
                    FaultFired = true;
                    LastFaultAddress = (uint)(FlashBaseAddress + alignedOffset);
                    FaultFlashSnapshot = ReadFlashSnapshot();
                    ApplyWriteFault(alignedOffset, oldWord, newWord);
                    var faultedAccessValue = ReadCurrentValue(bank, localOffset, width);
                    if(cursor > 0)
                    {
                        faultedAccessValue = OverlayWriteChunk64(faultedAccessValue, value, 0, 0, cursor);
                    }
                    return faultedAccessValue;
                }

                WriteShadowWord(alignedOffset, newWord);
                cursor += bytesInWord;
            }

            return value;
        }

        private bool TryResolveFlashBank(long physicalAddress, out Bank bank, out long localOffset)
        {
            var relative = physicalAddress - FlashBaseAddress;
            if(relative < 0 || relative >= FlashSize)
            {
                bank = null;
                localOffset = 0;
                return false;
            }

            if(relative < flash1Size)
            {
                bank = banks[0];
                localOffset = relative;
                return true;
            }

            bank = banks[1];
            localOffset = relative - flash1Size;
            return true;
        }

        private static uint OverlayWriteChunk(uint oldWord, ulong value, int sourceByteOffset, int inWordOffset, int bytesInWord)
        {
            var newWord = oldWord;
            for(var i = 0; i < bytesInWord; i++)
            {
                var sourceIndex = sourceByteOffset + i;
                var sourceByte = sourceIndex < sizeof(ulong)
                    ? (uint)((value >> (8 * sourceIndex)) & 0xFFUL)
                    : 0u;
                var targetShift = (inWordOffset + i) * 8;
                newWord = (newWord & ~(0xFFu << targetShift)) | (sourceByte << targetShift);
            }
            return newWord;
        }

        private static ulong OverlayWriteChunk64(ulong oldValue, ulong value, int sourceByteOffset, int inValueOffset, int bytesToWrite)
        {
            var newValue = oldValue;
            for(var i = 0; i < bytesToWrite; i++)
            {
                var sourceIndex = sourceByteOffset + i;
                var sourceByte = sourceIndex < sizeof(ulong)
                    ? (value >> (8 * sourceIndex)) & 0xFFUL
                    : 0UL;
                var targetShift = (inValueOffset + i) * 8;
                newValue = (newValue & ~(0xFFUL << targetShift)) | (sourceByte << targetShift);
            }
            return newValue;
        }

        private void HandleTrackedErase(Bank bank, long sectorOffset, int eraseSize, ulong wearPc)
        {
            if(FaultRequiresImmediateStop)
            {
                return;
            }
            EnsureShadow();

            var pc = CurrentCpuPc();
            bool worn = Wear.RecordErase(bank.CombinedBaseOffset + sectorOffset, eraseSize, wearPc, Bank.SectorSize);
            if(tracker.RecordEraseAndCheckFault(bank.CombinedBaseOffset + sectorOffset, eraseSize, pc))
            {
                EraseFaultFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + bank.CombinedBaseOffset + sectorOffset);

                if(EraseFaultMode == 1)
                {
                    var half = eraseSize / 2;
                    EraseRange(bank.CombinedBaseOffset + sectorOffset, half);
                    var nextStart = bank.CombinedBaseOffset + sectorOffset + eraseSize;
                    if(nextStart < FlashSize)
                    {
                        EraseRange(nextStart, Math.Min(eraseSize / 4, (int)(FlashSize - nextStart)));
                    }
                }
                else
                {
                    var combinedOffset = bank.CombinedBaseOffset + sectorOffset;
                    var neutralMode = (TornWordMode ?? "fixed").Trim().ToLowerInvariant();
                    if(neutralMode != "fixed")
                    {
                        var previous = Flash.ReadBytes(combinedOffset, eraseSize, this);
                        var torn = FaultTracker.BuildFlashTornEraseSpan(
                            previous, combinedOffset, EraseFill, 4, neutralMode,
                            TornWordSeed, TotalPageErases);
                        Flash.WriteBytes(combinedOffset, torn, 0, torn.Length, this);
                        WriteShadowBytes(combinedOffset, torn);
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
                        EraseRange(combinedOffset, eraseSize);
                    }
                    else if(tornMode == "corrupted")
                    {
                        var corrupted = tracker.BuildCorruptedErasedSpan(combinedOffset, eraseSize, EraseFill, 4);
                        Flash.WriteBytes(combinedOffset, corrupted, 0, corrupted.Length, this);
                        WriteShadowBytes(combinedOffset, corrupted);
                    }
                    else
                    {
                        EraseRange(combinedOffset, eraseSize / 2);
                    }
                    }
                }
                FaultFlashSnapshot = ReadFlashSnapshot();
                return;
            }

            if(worn)
            {
                long offset = bank.CombinedBaseOffset + sectorOffset;
                var data = Wear.ErasedBytes(offset, eraseSize, EraseFill);
                Flash.WriteBytes(offset, data, 0, data.Length, this);
                WriteShadowBytes(offset, data);
                bank.TriggerError(Error.Operation);
            }
            else
            {
                EraseRange(bank.CombinedBaseOffset + sectorOffset, eraseSize);
            }
        }

        private void ApplyWriteFault(long alignedOffset, uint oldWord, uint newWord)
        {
            switch(WriteFaultMode)
            {
            case 1:
                WriteWordFault(alignedOffset, oldWord, ApplyBitCorruption(alignedOffset, oldWord, newWord));
                break;
            case 2:
            {
                var silentValue = ((TotalWordWrites & 1UL) == 0UL) ? 0xFFFFFFFFU : 0x00000000U;
                WriteWordFault(alignedOffset, oldWord, silentValue);
                break;
            }
            case 4:
                WriteWordFault(alignedOffset, oldWord, newWord);
                ApplyNeighborDisturb(alignedOffset);
                break;
            case 5:
                WriteWordFault(alignedOffset, oldWord, newWord);
                ApplyWearCorruption(alignedOffset);
                break;
            case 6:
                DriverErrorFired = true;
                WriteWordFault(alignedOffset, oldWord, oldWord);
                SetProgrammingErrorForOffset(alignedOffset);
                break;
            case 3:
                WriteWordFault(alignedOffset, oldWord, oldWord);
                break;
            case 0:
            {
                var torn = FaultTracker.BuildFlashTornProgramValue(
                    oldWord, newWord, 4, EraseFill, TornWordMode,
                    TornWordSeed, TotalWordWrites, alignedOffset);
                WriteWordFault(alignedOffset, oldWord, (uint)torn);
                break;
            }
            default:
                WriteWordFault(alignedOffset, oldWord, oldWord);
                break;
            }
        }

        private void SetProgrammingErrorForOffset(long alignedOffset)
        {
            if(!TryResolveFlashBank(FlashBaseAddress + alignedOffset, out var bank, out _))
            {
                return;
            }
            bank.SetProgrammingErrorStatus();
        }

        private void WriteWordFault(long alignedOffset, uint shadowOldWord, uint value)
        {
            var bytes = FaultTracker.WordToBytes(value);
            Flash.WriteBytes(alignedOffset, bytes, 0, bytes.Length, this);
            WriteSnapshotBytes(alignedOffset, bytes);
            WriteShadowBytes(alignedOffset, bytes);
        }

        private void ApplyNeighborDisturb(long alignedOffset)
        {
            foreach(var offset in new[] { alignedOffset - 4, alignedOffset + 4 })
            {
                if(offset < 0 || offset + 4 > FlashSize)
                {
                    continue;
                }
                var oldWord = ReadWordFromShadow(offset);
                var seed = tracker.BuildFaultSeed((int)offset);
                var disturbMask = FaultTracker.NextLcg(ref seed) & 0x11111111U;
                var disturbed = oldWord & ~disturbMask;
                var bytes = FaultTracker.WordToBytes(disturbed);
                Flash.WriteBytes(offset, bytes, 0, bytes.Length, this);
                WriteSnapshotBytes(offset, bytes);
                WriteShadowBytes(offset, bytes);
            }
        }

        private void ApplyWearCorruption(long alignedOffset)
        {
            var pageStart = (alignedOffset / PageSize) * PageSize;
            var seed = tracker.BuildFaultSeed((int)alignedOffset);
            for(var i = 0; i < 4; i++)
            {
                var candidate = pageStart + ((long)(FaultTracker.NextLcg(ref seed) % (uint)PageSize) & ~3L);
                if(candidate < 0 || candidate + 4 > FlashSize)
                {
                    continue;
                }
                var oldWord = ReadWordFromShadow(candidate);
                var corrupted = oldWord & ~(1u << (int)(FaultTracker.NextLcg(ref seed) % 32));
                var bytes = FaultTracker.WordToBytes(corrupted);
                Flash.WriteBytes(candidate, bytes, 0, bytes.Length, this);
                WriteSnapshotBytes(candidate, bytes);
                WriteShadowBytes(candidate, bytes);
            }
        }

        private uint ApplyBitCorruption(long alignedOffset, uint oldWord, uint newWord)
        {
            var seed = tracker.BuildFaultSeed((int)alignedOffset);
            var keepMask = FaultTracker.NextLcg(ref seed);
            var bitsToFlip = oldWord & ~newWord;
            var actuallyFlipped = bitsToFlip & keepMask;
            return oldWord & ~actuallyFlipped;
        }

        private void EraseRange(long offset, int size)
        {
            if(size <= 0)
            {
                return;
            }
            var fill = new byte[size];
            for(var i = 0; i < size; i++)
            {
                fill[i] = EraseFill;
            }
            Flash.WriteBytes(offset, fill, 0, fill.Length, this);
            WriteShadowBytes(offset, fill);
        }

        private void RestoreRangeFromShadow(long offset, int size)
        {
            if(flashShadow == null || size <= 0)
            {
                return;
            }
            var start = Math.Max(0, (int)(offset & ~3L));
            var end = Math.Min((int)FlashSize, (int)(offset + size + 3) & ~3);
            if(end <= start)
            {
                return;
            }
            var len = end - start;
            var bytes = new byte[len];
            Array.Copy(flashShadow, start, bytes, 0, len);
            Flash.WriteBytes(start, bytes, 0, len, this);
        }

        private void RestoreWordFromShadow(long alignedOffset)
        {
            var oldWord = ReadWordFromShadow(alignedOffset);
            var bytes = FaultTracker.WordToBytes(oldWord);
            Flash.WriteBytes(alignedOffset, bytes, 0, bytes.Length, this);
        }

        private void EnsureShadow()
        {
            if(flashShadow == null)
            {
                flashShadow = ReadFlashSnapshot();
            }
        }

        private byte[] ReadFlashSnapshot()
        {
            return Flash.ReadBytes(0, checked((int)FlashSize));
        }

        private uint ReadWordFromShadow(long alignedOffset)
        {
            var off = (int)alignedOffset;
            return (uint)(flashShadow[off]
                | (flashShadow[off + 1] << 8)
                | (flashShadow[off + 2] << 16)
                | (flashShadow[off + 3] << 24));
        }

        private ulong ReadCurrentValue(Bank bank, long localOffset, uint width)
        {
            switch(width)
            {
            case 0:
                return 0;
            case 1:
                return bank.Memory.ReadByte(localOffset);
            case 2:
                return bank.Memory.ReadWord(localOffset);
            case 4:
                return bank.Memory.ReadDoubleWord(localOffset);
            case 8:
                return (ulong)bank.Memory.ReadDoubleWord(localOffset)
                    | ((ulong)bank.Memory.ReadDoubleWord(localOffset + 4) << 32);
            default:
            {
                var bytes = Flash.ReadBytes(bank.CombinedBaseOffset + localOffset, checked((int)width));
                ulong value = 0;
                for(var i = 0; i < bytes.Length && i < sizeof(ulong); i++)
                {
                    value |= (ulong)bytes[i] << (8 * i);
                }
                return value;
            }
            }
        }

        private void UpdateShadowWord(long alignedOffset)
        {
            if(flashShadow == null)
            {
                return;
            }
            var bytes = Flash.ReadBytes(alignedOffset, 4);
            WriteShadowBytes(alignedOffset, bytes);
        }

        private void WriteShadowWord(long alignedOffset, uint value)
        {
            if(flashShadow == null)
            {
                return;
            }
            WriteShadowBytes(alignedOffset, FaultTracker.WordToBytes(value));
        }

        private void WriteShadowBytes(long offset, byte[] bytes)
        {
            if(flashShadow == null)
            {
                return;
            }
            Array.Copy(bytes, 0, flashShadow, (int)offset, bytes.Length);
        }

        private void WriteSnapshotBytes(long offset, byte[] bytes)
        {
            if(FaultFlashSnapshot == null)
            {
                return;
            }
            Array.Copy(bytes, 0, FaultFlashSnapshot, (int)offset, bytes.Length);
        }

        private uint optionStatusCurrentValue;
        private IValueRegisterField optionStatusProgramRegister;
        private readonly LockRegister optionControlLock;
        private readonly Bank[] banks;
        private readonly MappedMemory flash1;
        private readonly MappedMemory flash2;
        private readonly long flash1Size;
        private byte[] flashShadow;
        private readonly CpuMemoryAccessHook memoryAccessHooks = new CpuMemoryAccessHook();
        private bool memoryProgramHooksInstalled;

        private static readonly uint[] ControlBankKey = { 0x45670123, 0xCDEF89AB };
        private static readonly uint[] OptionControlKey = { 0x08192A3B, 0x4C5D6E7F };
        private const int NrOfBanks = 2;

        public enum Error
        {
            ProgrammingSequence,
            Operation,
            SingleECC,
            DoubleECC,
            Inconsistency,
        }

        private class Bank
        {
            public Bank(STM32H7FlashController parent, int id, MappedMemory memory, long combinedBaseOffset)
            {
                Timing = new H7BankTiming(parent, parent.TimingCalibration);
                this.parent = parent;
                this.Id = id;
                this.memory = memory;
                this.CombinedBaseOffset = combinedBaseOffset;

                controlBankLock = new LockRegister(parent, $"{nameof(controlBankLock)}{id}", ControlBankKey);
            }

            public void Reset()
            {
                Timing.Reset();
                Parallelism = 3;
                controlBankLock.Reset();
                bankWriteBufferCounter = 0;
                bankWriteBufferAddress = 0;
            }

            public void ProgramCurrentValues()
            {
                bankWriteProtectionCurrentValue = (byte)bankWriteProtectionProgramRegister.Value;
            }

            public void HandleMassErase()
            {
                bankEraseRequest.Value = true;
                BankErase();
            }

            public void TriggerError(Error error)
            {
                switch(error)
                {
                case Error.ProgrammingSequence:
                    bankProgrammingErrorStatus.Value = true;
                    break;
                case Error.Operation:
                    bankOperationErrorStatus.Value = true;
                    break;
                case Error.SingleECC:
                    bankSingleEccErrorStatus.Value = true;
                    break;
                case Error.DoubleECC:
                    bankDoubleEccErrorStatus.Value = true;
                    break;
                case Error.Inconsistency:
                    bankInconsistencyErrorStatus.Value = true;
                    break;
                default:
                    parent.WarningLog("Invalid error type {0}. Ignoring operation.", error);
                    return;
                }
                parent.UpdateInterrupts();
            }

            public ulong HandleMemoryProgramWrite(long localOffset, uint width, ulong value, ulong pc = 0)
            {
                if(parent.OperationTiming != FlashTiming.Off && bankWriteEnabled.Value
                    && !Timing.Stage(localOffset, width, value))
                {
                    bankProgrammingErrorStatus.Value = true;
                    parent.UpdateInterrupts();
                    return parent.ReadCurrentValue(this, localOffset, width);
                }
                if(!bankWriteEnabled.Value || bankInconsistencyErrorStatus.Value)
                {
                    bankProgrammingErrorStatus.Value = true;
                    parent.UpdateInterrupts();
                    return parent.ReadCurrentValue(this, localOffset, width);
                }

                if(bankWriteBufferCounter == 0)
                {
                    bankWriteBufferAddress = (ulong)localOffset;
                }
                else if(bankWriteBufferAddress + (ulong)bankWriteBufferCounter != (ulong)localOffset)
                {
                    bankInconsistencyErrorStatus.Value = true;
                    parent.UpdateInterrupts();
                    return parent.ReadCurrentValue(this, localOffset, width);
                }

                if(parent.Wear.FailureEnabled && parent.Wear.RejectProgram(CombinedBaseOffset + localOffset, (int)width, pc))
                {
                    if(parent.OperationTiming != FlashTiming.Off) Timing.AbortInFlight();
                    bankWriteBufferCounter = 0;
                    TriggerError(Error.Operation);
                    return parent.ReadCurrentValue(this, localOffset, width);
                }
                var filteredValue = parent.HandleTrackedWrite(this, localOffset, width, value, pc);
                if(parent.OperationTiming != FlashTiming.Off && bankWriteEnabled.Value)
                {
                    Timing.UpdateStaged(localOffset, width, filteredValue);
                    if(parent.AnyFaultFired && parent.FaultRequiresImmediateStop)
                    {
                        Timing.AbortInFlight();
                        bankWriteBufferCounter = 0;
                        return filteredValue;
                    }
                }

                bankWriteBufferCounter += (int)width;
                if(bankWriteBufferCounter >= WriteBufferSize)
                {
                    if(bankWriteBufferCounter > WriteBufferSize)
                    {
                        parent.WarningLog("More than the required number of bytes (32 bytes) have been written to Flash Bank {0}", Id);
                    }
                    FinishProgramWrite();
                }
                return filteredValue;
            }

            public void DefineRegisters()
            {
                var bankOffset = (Id - 1) * BanksOffset;

                (Registers.KeyBank1 + bankOffset).Define(parent)
                    .WithValueField(0, 32, FieldMode.Write, name: $"FLASH_KEYR{Id}",
                        writeCallback: (_, value) => controlBankLock.ConsumeValue((uint)value));

                (Registers.ControlBank1 + bankOffset).Define(parent, 0x31)
                    .WithFlag(0, FieldMode.Read | FieldMode.Set, name: $"LOCK{Id}",
                        valueProviderCallback: _ => controlBankLock.IsLocked,
                        writeCallback: (_, value) =>
                        {
                            if(value)
                            {
                                controlBankLock.Lock();
                            }
                        })
                    .WithFlag(1, out bankWriteEnabled, name: $"PG{Id}",
                        changeCallback: (_, val) => HandleProgramWriteEnableChange(val))
                    .WithFlag(2, out bankSectorEraseRequest, name: $"SER{Id}")
                    .WithFlag(3, out bankEraseRequest, name: $"BER{Id}")
                    .WithTag($"PSIZE{Id}", 4, 2)
                    .WithFlag(6, FieldMode.Set | FieldMode.Read, name: $"FW{Id}",
                        valueProviderCallback: _ => false,
                        writeCallback: (_, val) => { if(val) FinishProgramWrite(); })
                    .WithFlag(7, FieldMode.Set | FieldMode.Read, name: $"START{Id}",
                        valueProviderCallback: _ => false,
                        writeCallback: (_, val) => { if(val) BankErase(); })
                    .WithValueField(8, 3, out bankSectorEraseNumber, name: $"SNB{Id}")
                    .WithReservedBits(11, 4)
                    .WithTaggedFlag($"CRC_EN", 15)
                    .WithFlag(16, out bankEndOfProgramIrqEnabled, name: $"EOPIE{Id}")
                    .WithTaggedFlag($"WRPERRIE{Id}", 17)
                    .WithFlag(18, out bankProgrammingErrorIrqEnable, name: $"PGSERRIE{Id}")
                    .WithTaggedFlag($"STRBERRIE{Id}", 19)
                    .WithReservedBits(20, 1)
                    .WithFlag(21, out bankInconsistencyErrorIrqEnable, name: $"INCERRIE{Id}")
                    .WithFlag(22, out bankOperationErrorIrqEnable, name: $"OPERRIE{Id}")
                    .WithTaggedFlag($"RDPERRIE{Id}", 23)
                    .WithTaggedFlag($"RDSERRIE{Id}", 24)
                    .WithFlag(25, out bankSingleEccErrorIrqEnable, name: $"SNECCERRIE{Id}")
                    .WithFlag(26, out bankDoubleEccErrorIrqEnable, name: $"DBECCERRIE{Id}")
                    .WithTaggedFlag($"CRCENDIE{Id}", 27)
                    .WithTaggedFlag($"CRCRDERRIE{Id}", 28)
                    .WithReservedBits(29, 3);

                (Registers.StatusBank1 + bankOffset).Define(parent)
                    .WithFlag(0, FieldMode.Read, name: $"BSY{Id}", valueProviderCallback: _ => Timing.Busy)
                    .WithFlag(1, FieldMode.Read, name: $"WBNE{Id}",
                        valueProviderCallback: _ => bankWriteEnabled.Value && bankWriteBufferCounter > 0)
                    .WithFlag(2, FieldMode.Read, name: $"QW{Id}", valueProviderCallback: _ => Timing.Busy)
                    .WithTaggedFlag($"CRC_BUSY{Id}", 3)
                    .WithReservedBits(4, 12)
                    .WithFlag(16, out bankEndOfProgramIrqStatus, name: $"EOP{Id}")
                    .WithTaggedFlag($"WRPERR{Id}", 17)
                    .WithFlag(18, out bankProgrammingErrorStatus, FieldMode.Read, name: $"PGSERR{Id}")
                    .WithTaggedFlag($"STRBERR{Id}", 19)
                    .WithReservedBits(20, 1)
                    .WithFlag(21, out bankInconsistencyErrorStatus, FieldMode.Read, name: $"INCERR{Id}")
                    .WithFlag(22, out bankOperationErrorStatus, FieldMode.Read, name: $"OPERR{Id}")
                    .WithTaggedFlag($"RDPERR{Id}", 23)
                    .WithTaggedFlag($"RDSERR{Id}", 24)
                    .WithFlag(25, out bankSingleEccErrorStatus, FieldMode.Read, name: $"SNECCERR{Id}")
                    .WithFlag(26, out bankDoubleEccErrorStatus, FieldMode.Read, name: $"DBECCERR{Id}")
                    .WithTaggedFlag($"CRCEND{Id}", 27)
                    .WithReservedBits(28, 4);

                (Registers.ClearControlBank1 + bankOffset).Define(parent)
                    .WithReservedBits(0, 16)
                    .WithFlag(16, FieldMode.Set, name: $"CLR_EOP{Id}",
                        writeCallback: (_, val) => { if(val) bankEndOfProgramIrqStatus.Value = false; })
                    .WithTaggedFlag($"CLR_WRPERR{Id}", 17)
                    .WithFlag(18, FieldMode.Set, name: $"CLR_PGSERR{Id}",
                        writeCallback: (_, val) => { if(val) bankProgrammingErrorStatus.Value = false; })
                    .WithTaggedFlag($"CLR_STRBERR{Id}", 19)
                    .WithReservedBits(20, 1)
                    .WithFlag(21, FieldMode.Set, name: $"CLR_INCERR{Id}",
                        writeCallback: (_, val) => { if(val) bankInconsistencyErrorStatus.Value = false; })
                    .WithFlag(22, FieldMode.Set, name: $"CLR_OPERR{Id}",
                        writeCallback: (_, val) => { if(val) bankOperationErrorStatus.Value = false; })
                    .WithTaggedFlag($"CLR_RDPERR{Id}", 23)
                    .WithTaggedFlag($"CLR_RDSERR{Id}", 24)
                    .WithFlag(25, FieldMode.Set, name: $"CLR_SNECCERR{Id}",
                        writeCallback: (_, val) => { if(val) bankSingleEccErrorStatus.Value = false; })
                    .WithFlag(26, FieldMode.Set, name: $"CLR_DBECCERR{Id}",
                        writeCallback: (_, val) => { if(val) bankDoubleEccErrorStatus.Value = false; })
                    .WithTaggedFlag($"CLR_CRCEND{Id}", 27)
                    .WithReservedBits(28, 4)
                    .WithWriteCallback((_, __) => parent.UpdateInterrupts());

                (Registers.WriteSectorProtectionCurrentBank1 + bankOffset).Define(parent)
                    .WithValueField(0, 8, FieldMode.Read, name: $"WRPSn{Id}", valueProviderCallback: _ => bankWriteProtectionCurrentValue)
                    .WithReservedBits(8, 24);

                (Registers.WriteSectorProtectionProgramBank1 + bankOffset).Define(parent, 0xFF, false)
                    .WithValueField(0, 8, out bankWriteProtectionProgramRegister, name: $"WRPSn{Id}", softResettable: false)
                    .WithReservedBits(8, 24);
            }

            public int Id { get; }

            public long CombinedBaseOffset { get; }

            public bool IrqStatus => (bankEndOfProgramIrqEnabled.Value && bankEndOfProgramIrqStatus.Value)
                                     || (bankInconsistencyErrorIrqEnable.Value && bankInconsistencyErrorStatus.Value)
                                     || (bankProgrammingErrorIrqEnable.Value && bankProgrammingErrorStatus.Value)
                                     || (bankOperationErrorIrqEnable.Value && bankOperationErrorStatus.Value)
                                     || (bankSingleEccErrorIrqEnable.Value && bankSingleEccErrorStatus.Value)
                                     || (bankDoubleEccErrorIrqEnable.Value && bankDoubleEccErrorStatus.Value);

            public bool WriteEnabled => bankWriteEnabled.Value;

            public MappedMemory Memory => memory;

            public void SetProgrammingErrorStatus()
            {
                bankProgrammingErrorStatus.Value = true;
                parent.UpdateInterrupts();
            }

            private void BankErase()
            {
                if(bankEraseRequest.Value)
                {
                    StartErase(0, (int)memory.Size, true);
                }
                else if(bankSectorEraseRequest.Value)
                {
                    var sectorIdx = bankSectorEraseNumber.Value;
                    var sectorStartAddr = (long)(sectorIdx * SectorSize);
                    StartErase(sectorStartAddr, SectorSize, false);
                }
                else
                {
                    parent.WarningLog("Trying to perform a bank erase operation but neither Bank Erase Request nor Sector Erase Request was selected.");
                }
            }

            private void StartErase(long start, int size, bool mass)
            {
                ulong wearPc = parent.Wear.Enabled ? parent.CurrentCpuPc() : 0UL;
                if(parent.OperationTiming == FlashTiming.Off)
                {
                    parent.HandleTrackedErase(this, start, size, wearPc);
                    EndOperation();
                    return;
                }
                Timing.Erase(parent.OperationTiming, Parallelism, mass, () =>
                {
                    parent.HandleTrackedErase(this, start, size, wearPc);
                    EndOperation();
                });
            }

            private void HandleProgramWriteEnableChange(bool value)
            {
                if(value && parent.OperationTiming != FlashTiming.Off)
                {
                    Timing.Prepare(memory, memory.Size);
                }
                var hooksShouldBeInstalled = value || parent.banks.Any(bank => bank.Id != Id && bank.WriteEnabled);
                parent.UpdateMemoryProgramHooks(hooksShouldBeInstalled);

                bankWriteBufferCounter = 0;
            }

            private void FinishProgramWrite()
            {
                bankWriteBufferCounter = 0;
                if(parent.OperationTiming != FlashTiming.Off)
                {
                    Timing.Program(parent.OperationTiming, Parallelism, EndOperation);
                    return;
                }
                EndOperation();
            }

            private void EndOperation()
            {
                bankEndOfProgramIrqStatus.Value = true;
                parent.UpdateInterrupts();
            }

            private IValueRegisterField bankWriteProtectionProgramRegister;
            private IFlagRegisterField bankEraseRequest;
            private IFlagRegisterField bankSectorEraseRequest;
            private IValueRegisterField bankSectorEraseNumber;
            private IFlagRegisterField bankEndOfProgramIrqEnabled;
            private IFlagRegisterField bankEndOfProgramIrqStatus;
            private IFlagRegisterField bankWriteEnabled;
            private IFlagRegisterField bankInconsistencyErrorIrqEnable;
            private IFlagRegisterField bankInconsistencyErrorStatus;
            private IFlagRegisterField bankProgrammingErrorIrqEnable;
            private IFlagRegisterField bankProgrammingErrorStatus;
            private IFlagRegisterField bankOperationErrorIrqEnable;
            private IFlagRegisterField bankOperationErrorStatus;
            private IFlagRegisterField bankSingleEccErrorIrqEnable;
            private IFlagRegisterField bankSingleEccErrorStatus;
            private IFlagRegisterField bankDoubleEccErrorIrqEnable;
            private IFlagRegisterField bankDoubleEccErrorStatus;

            private byte bankWriteProtectionCurrentValue;
            private int bankWriteBufferCounter;
            private ulong bankWriteBufferAddress;

            public H7BankTiming Timing { get; }
            public uint Parallelism { get; set; }
            private readonly STM32H7FlashController parent;
            private readonly MappedMemory memory;
            private readonly LockRegister controlBankLock;

            private const int BanksOffset = 0x100;
            public const int SectorSize = 0x20000;
            private const int WriteBufferSize = 32;
        }

        public class DualBankFlashView : IMemory
        {
            public DualBankFlashView(IMachine machine, MappedMemory bank1, MappedMemory bank2)
            {
                this.machine = machine;
                this.bank1 = bank1;
                this.bank2 = bank2;
                this.bank1Size = bank1.Size;
            }

            public long Size => bank1.Size + bank2.Size;

            public void Reset()
            {
            }

            public byte ReadByte(long offset)
            {
                return Resolve(offset).Memory.ReadByte(Resolve(offset).LocalOffset);
            }

            public ushort ReadWord(long offset)
            {
                var bytes = ReadBytes(offset, 2);
                return (ushort)(bytes[0] | (bytes[1] << 8));
            }

            public uint ReadDoubleWord(long offset)
            {
                var bytes = ReadBytes(offset, 4);
                return (uint)(bytes[0]
                    | (bytes[1] << 8)
                    | (bytes[2] << 16)
                    | (bytes[3] << 24));
            }

            public ulong ReadQuadWord(long offset)
            {
                var bytes = ReadBytes(offset, 8);
                ulong result = 0;
                for(var i = 0; i < bytes.Length; i++)
                {
                    result |= (ulong)bytes[i] << (8 * i);
                }
                return result;
            }

            public byte[] ReadBytes(long offset, int count)
            {
                return ReadBytes(offset, count, this);
            }

            public byte[] ReadBytes(long offset, int count, IPeripheral context = null)
            {
                var result = new byte[count];
                var read = 0;
                while(read < count)
                {
                    var region = Resolve(offset + read);
                    var chunk = Math.Min(count - read, (int)(region.Memory.Size - region.LocalOffset));
                    var data = region.Memory.ReadBytes(region.LocalOffset, chunk);
                    Array.Copy(data, 0, result, read, chunk);
                    read += chunk;
                }
                return result;
            }

            public void WriteByte(long offset, byte value)
            {
                Resolve(offset).Memory.WriteByte(Resolve(offset).LocalOffset, value);
            }

            public void WriteWord(long offset, ushort value)
            {
                WriteBytes(offset, new[]
                {
                    (byte)(value & 0xFF),
                    (byte)((value >> 8) & 0xFF),
                }, 0, 2, this);
            }

            public void WriteDoubleWord(long offset, uint value)
            {
                WriteBytes(offset, new[]
                {
                    (byte)(value & 0xFF),
                    (byte)((value >> 8) & 0xFF),
                    (byte)((value >> 16) & 0xFF),
                    (byte)((value >> 24) & 0xFF),
                }, 0, 4, this);
            }

            public void WriteQuadWord(long offset, ulong value)
            {
                var bytes = new byte[8];
                for(var i = 0; i < bytes.Length; i++)
                {
                    bytes[i] = (byte)((value >> (8 * i)) & 0xFF);
                }
                WriteBytes(offset, bytes, 0, bytes.Length, this);
            }

            public void WriteBytes(long offset, byte[] array)
            {
                WriteBytes(offset, array, 0, array.Length, this);
            }

            public void WriteBytes(long offset, byte[] array, int startingIndex, int count, IPeripheral context = null)
            {
                var written = 0;
                while(written < count)
                {
                    var region = Resolve(offset + written);
                    var chunk = Math.Min(count - written, (int)(region.Memory.Size - region.LocalOffset));
                    region.Memory.WriteBytes(region.LocalOffset, array, startingIndex + written, chunk, context);
                    written += chunk;
                }
            }

            private (MappedMemory Memory, long LocalOffset) Resolve(long offset)
            {
                if(offset < 0 || offset >= Size)
                {
                    throw new RecoverableException($"Offset 0x{offset:X} outside flash view");
                }
                if(offset < bank1Size)
                {
                    return (bank1, offset);
                }
                return (bank2, offset - bank1Size);
            }

            private readonly IMachine machine;
            private readonly MappedMemory bank1;
            private readonly MappedMemory bank2;
            private readonly long bank1Size;
        }

        private enum Registers
        {
            AccessControl = 0x000,
            KeyBank1 = 0x004,
            OptionKey = 0x008,
            ControlBank1 = 0x00C,
            StatusBank1 = 0x010,
            ClearControlBank1 = 0x014,
            OptionControl = 0x018,
            OptionStatusCurrent = 0x01C,
            OptionStatusProgram = 0x020,
            OptionClearControl = 0x024,
            ProtectionAddressCurrentBank1 = 0x028,
            ProtectionAddressProgramBank1 = 0x02C,
            SecureAddressCurrentBank1 = 0x030,
            SecureAddressProgramBank1 = 0x034,
            WriteSectorProtectionCurrentBank1 = 0x038,
            WriteSectorProtectionProgramBank1 = 0x03C,
            BootAddressCurrent = 0x040,
            BootAddressProgram = 0x044,
            CRCControlBank1 = 0x050,
            CRCStartAddressBank1 = 0x054,
            CRCEndAddressBank1 = 0x058,
            CRCData = 0x05C,
            ECCFailAddressBank1 = 0x060,
            KeyBank2 = 0x104,
            ControlBank2 = 0x10C,
            StatusBank2 = 0x110,
            ClearControlBank2 = 0x114,
            ProtectionAddressCurrentBank2 = 0x128,
            ProtectionAddressProgramBank2 = 0x12C,
            SecureAddressCurrentBank2 = 0x130,
            SecureAddressProgramBank2 = 0x134,
            WriteSectorProtectionCurrentBank2 = 0x138,
            WriteSectorProtectionProgramBank2 = 0x13C,
            CRCControlBank2 = 0x150,
            CRCStartAddressBank2 = 0x154,
            CRCEndAddressBank2 = 0x158,
            ECCFailAddressBank2 = 0x160,
        }
    }
}
