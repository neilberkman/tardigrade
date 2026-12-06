// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;

using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Peripherals.Miscellaneous;

namespace Antmicro.Renode.Peripherals.Memory
{
    // Generic register-mapped NVM controller.
    // Models the common command handshake:
    //   write Address register
    //   write Data register
    //   write WriteCommandValue to Command register
    //   poll Status register for SuccessStatusValue
    //
    // The controller delegates storage semantics and write-fault behavior to NVMemory.
    //
    // ITardigradeFaultInjectable is implemented so the audit engine can bind to
    // this controller as a fault backend without a mid-campaign missing-member
    // abort.  Declaring the interface also makes any missing member a load-time
    // C# compile error instead of a runtime AttributeError deep in a sweep.
    public class GenericNvmController : BasicDoubleWordPeripheral, IKnownSize, ITardigradeFaultInjectable
    {
        public GenericNvmController(IMachine machine) : base(machine)
        {
            Reset();
        }

        public override void Reset()
        {
            base.Reset();

            registers.Clear();
            commandRegisterValue = 0U;
            addressRegisterValue = 0U;
            dataRegisterValue = 0U;
            statusRegisterValue = SuccessStatusValue;
            illegalOperation = false;
            commandExecutions = 0UL;
            commandFaultFired = false;
            commandFaultMode = 0;
            faultAtCommandExecution = ulong.MaxValue;

            registers[StatusRegisterOffset] = statusRegisterValue;
        }

        public override uint ReadDoubleWord(long offset)
        {
            if(offset == CommandRegisterOffset)
            {
                return commandRegisterValue;
            }

            if(offset == StatusRegisterOffset)
            {
                return WriteInProgress ? 0U : statusRegisterValue;
            }

            if(offset == AddressRegisterOffset)
            {
                return addressRegisterValue;
            }

            if(offset == DataRegisterOffset)
            {
                return dataRegisterValue;
            }

            uint value;
            return registers.TryGetValue(offset, out value) ? value : 0U;
        }

        public override void WriteDoubleWord(long offset, uint value)
        {
            registers[offset] = value;

            if(offset == AddressRegisterOffset)
            {
                addressRegisterValue = value;
                return;
            }

            if(offset == DataRegisterOffset)
            {
                dataRegisterValue = value;
                return;
            }

            if(offset == StatusRegisterOffset)
            {
                statusRegisterValue = value;
                return;
            }

            if(offset == CommandRegisterOffset)
            {
                commandRegisterValue = value;
                ExecuteIfWriteCommand();
            }
        }

        public void InjectFault(long address, long length)
        {
            if(Nvm == null)
            {
                illegalOperation = true;
                return;
            }

            if(!TryNormalizeAddress(address, out var normalized))
            {
                return;
            }

            Nvm.InjectFault(normalized, length);
        }

        public void InjectPartialWrite(long address)
        {
            if(Nvm == null)
            {
                illegalOperation = true;
                return;
            }

            if(!TryNormalizeAddress(address, out var normalized))
            {
                return;
            }

            Nvm.InjectPartialWrite(normalized);
        }

        public bool WriteInProgress
        {
            get { return Nvm != null && Nvm.IsWriteInProgress(); }
        }

        public ulong WordWriteCount
        {
            get { return Nvm == null ? 0UL : Nvm.GetWordWriteCount(); }
        }

        public List<long> GetWriteLog()
        {
            return Nvm != null ? Nvm.WriteLog : new List<long>();
        }

        public void ClearWriteLog()
        {
            Nvm?.ClearWriteLog();
        }

        public long Size
        {
            get
            {
                var maxOffset = Math.Max(
                    Math.Max(CommandRegisterOffset, StatusRegisterOffset),
                    Math.Max(AddressRegisterOffset, DataRegisterOffset)
                );
                return Math.Max(MinControllerWindowSize, maxOffset + 4L);
            }
        }

        // Backing NVM model.
        public NVMemory Nvm { get; set; }

        // Address windows used to normalize absolute bus addresses to Nvm offsets.
        public long NvmBaseAddress { get; set; } = 0x10000000;
        public long NvReadOffset { get; set; } = 0x80000;

        // Register-map configuration.
        public long CommandRegisterOffset { get; set; } = 0x14;
        public long StatusRegisterOffset { get; set; } = 0x18;
        public long AddressRegisterOffset { get; set; } = 0x1C;
        public long DataRegisterOffset { get; set; } = 0x20;

        // Handshake values.
        public uint WriteCommandValue { get; set; } = 0x2;
        public uint EraseCommandValue { get; set; } = 0x3;
        public uint EraseWordCommandValue { get; set; } = 0x4;
        public uint SuccessStatusValue { get; set; } = 0x4;

        // Observability.
        public bool IllegalOperation
        {
            get { return illegalOperation; }
        }

        public ulong CommandExecutions
        {
            get { return commandExecutions; }
        }

        public ulong FaultAtCommandExecution
        {
            get { return faultAtCommandExecution; }
            set { faultAtCommandExecution = value; }
        }

        public bool CommandFaultFired
        {
            get { return commandFaultFired; }
            set { commandFaultFired = value; }
        }

        public int CommandFaultMode
        {
            get { return commandFaultMode; }
            set { commandFaultMode = value; }
        }

        public uint LastCommandAddress
        {
            get { return addressRegisterValue; }
        }

        // --- ITardigradeFaultInjectable ---------------------------------------
        //
        // All persistent-fault state lives in the backing NVMemory, so members
        // that model it forward to Nvm (null-guarded, because the .repl sets the
        // Nvm property after construction).  This controller has no page-erase
        // cycle and no shadow/diff engine, so those members are inert stubs.
        // A null Nvm returns benign defaults rather than throwing, matching the
        // controller's existing "illegal operation" tolerance.

        public IMemory Flash
        {
            get { return Nvm; }
        }

        public long FlashBaseAddress
        {
            get { return NvmBaseAddress; }
            set { NvmBaseAddress = value; }
        }

        public long FlashSize
        {
            get { return Nvm != null ? Nvm.Size : 0L; }
            set { }
        }

        public int PageSize { get; set; }

        public byte EraseFill
        {
            get { return Nvm != null ? Nvm.EraseFill : (byte)0xFF; }
            set { if(Nvm != null) { Nvm.EraseFill = value; } }
        }

        public ulong TotalWordWrites
        {
            get { return Nvm != null ? Nvm.TotalWordWrites : 0UL; }
            set { if(Nvm != null) { Nvm.TotalWordWrites = value; } }
        }

        public ulong FaultAtWordWrite
        {
            get { return Nvm != null ? Nvm.FaultAtWordWrite : ulong.MaxValue; }
            set { if(Nvm != null) { Nvm.FaultAtWordWrite = value; } }
        }

        public ulong TrackingStartAddress
        {
            get { return Nvm != null ? Nvm.TrackingStartAddress : 0UL; }
            set { if(Nvm != null) { Nvm.TrackingStartAddress = value; } }
        }

        public bool TrackingStarted
        {
            get { return Nvm == null || Nvm.TrackingStarted; }
        }

        public ulong ProgramAddressBase
        {
            get { return Nvm != null ? Nvm.ProgramAddressBase : 0UL; }
            set { if(Nvm != null) { Nvm.ProgramAddressBase = value; } }
        }

        public ulong LastFaultWriteIndex => Nvm != null ? Nvm.LastFaultWriteIndex : 0UL;
        public ulong LastFaultEraseIndex => Nvm != null ? Nvm.LastFaultEraseIndex : 0UL;
        public ulong LastFaultProgramAddress => Nvm != null ? Nvm.LastFaultProgramAddress : 0UL;
        public long LastFaultOffset => Nvm != null ? Nvm.LastFaultOffset : -1L;
        public int LastFaultProgramWidth => Nvm != null ? Nvm.LastFaultProgramWidth : 0;
        public int LastFaultEraseSize => Nvm != null ? Nvm.LastFaultEraseSize : 0;
        public byte[] LastFaultIntendedBytes => Nvm != null ? Nvm.LastFaultIntendedBytes : null;
        public byte[] LastFaultPreProgramBytes => Nvm != null ? Nvm.LastFaultPreProgramBytes : null;
        public byte[] LastFaultPreEraseBytes => Nvm != null ? Nvm.LastFaultPreEraseBytes : null;
        public byte[] LastFaultPostFaultBytes => Nvm != null ? Nvm.LastFaultPostFaultBytes : null;
        public byte[] LastFaultPostEraseBytes => Nvm != null ? Nvm.LastFaultPostEraseBytes : null;
        public byte[] FaultMemorySnapshot => Nvm != null ? Nvm.FaultMemorySnapshot : null;
        public int FaultMemorySnapshotSize => Nvm != null ? Nvm.FaultMemorySnapshotSize : 0;
        public bool FaultEvidenceExact => Nvm != null && Nvm.FaultEvidenceExact;
        public bool EraseFaultEvidenceExact => Nvm != null && Nvm.EraseFaultEvidenceExact;
        public int ProgramTraceCount => Nvm != null ? Nvm.ProgramTraceCount : 0;
        public IEnumerable<NVMemory.ProgramTraceRecord> DrainProgramTraceContexts()
        {
            return Nvm != null
                ? Nvm.DrainProgramTraceContexts()
                : Enumerable.Empty<NVMemory.ProgramTraceRecord>();
        }
        public string ProgramTraceToString() { return Nvm != null ? Nvm.ProgramTraceToString() : string.Empty; }
        public void ProgramTraceClear() { Nvm?.ProgramTraceClear(); }

        public bool FaultFired
        {
            get { return Nvm != null && Nvm.FaultEverFired; }
            set { if(Nvm != null) { Nvm.FaultEverFired = value; } }
        }

        // NVMemory commits exactly one word per program, so its write count is
        // per-write accurate (no diff-window approximation).
        public bool PerWriteAccurate
        {
            get { return true; }
        }

        public ulong TotalPageErases
        {
            get { return Nvm != null ? Nvm.TotalPageErases : 0UL; }
            set { if(Nvm != null) { Nvm.TotalPageErases = value; } }
        }

        public ulong FaultAtPageErase
        {
            get { return Nvm != null ? Nvm.FaultAtPageErase : ulong.MaxValue; }
            set { if(Nvm != null) { Nvm.FaultAtPageErase = value; } }
        }

        public bool EraseFaultFired
        {
            get { return Nvm != null && Nvm.EraseFaultFired; }
            set { if(Nvm != null) { Nvm.EraseFaultFired = value; } }
        }

        public bool AnyFaultFired
        {
            get { return Nvm != null && Nvm.AnyFaultFired; }
        }

        public bool FaultRequiresImmediateStop
        {
            get { return Nvm != null && Nvm.FaultRequiresImmediateStop; }
        }

        public bool DriverErrorFired
        {
            get { return Nvm != null && Nvm.DriverErrorFired; }
            set { if(Nvm != null) { Nvm.DriverErrorFired = value; } }
        }

        public uint LastFaultAddress
        {
            get { return Nvm != null ? Nvm.LastFaultAddress : 0U; }
            set { if(Nvm != null) { Nvm.LastFaultAddress = value; } }
        }

        public ulong LastFaultPC
        {
            get { return Nvm != null ? Nvm.LastFaultPC : 0UL; }
            set { if(Nvm != null) { Nvm.LastFaultPC = value; } }
        }

        public string LastFaultCallContext
        {
            get { return Nvm != null ? Nvm.LastFaultCallContext : null; }
            set { if(Nvm != null) { Nvm.LastFaultCallContext = value; } }
        }

        public string WriteCallContextToString()
        {
            return Nvm != null ? Nvm.WriteCallContextToString() : string.Empty;
        }

        public string EraseCallContextToString()
        {
            return Nvm != null ? Nvm.EraseCallContextToString() : string.Empty;
        }

        public byte[] FaultFlashSnapshot
        {
            get { return Nvm != null ? Nvm.FaultFlashSnapshot : null; }
            set { if(Nvm != null) { Nvm.FaultFlashSnapshot = value; } }
        }

        public int WriteFaultMode
        {
            get { return Nvm != null ? Nvm.WriteFaultMode : 0; }
            set { if(Nvm != null) { Nvm.WriteFaultMode = value; } }
        }

        public int EraseFaultMode
        {
            get { return Nvm != null ? Nvm.EraseFaultMode : 0; }
            set { if(Nvm != null) { Nvm.EraseFaultMode = value; } }
        }

        public uint CorruptionSeed
        {
            get { return Nvm != null ? Nvm.CorruptionSeed : 0U; }
            set { if(Nvm != null) { Nvm.CorruptionSeed = value; } }
        }

        public string MramTornWordMode
        {
            get { return Nvm != null ? Nvm.MramTornWordMode : "half"; }
            set { if(Nvm != null) { Nvm.MramTornWordMode = value; } }
        }

        public uint MramTornWordSeed
        {
            get { return Nvm != null ? Nvm.MramTornWordSeed : 0U; }
            set { if(Nvm != null) { Nvm.MramTornWordSeed = value; } }
        }

        public int UncorrectableWordCount => Nvm != null ? Nvm.UncorrectableWordCount : 0;
        public bool LastFaultMarkedUncorrectable => Nvm != null && Nvm.LastFaultMarkedUncorrectable;
        public ulong UncorrectableReadCount => Nvm != null ? Nvm.UncorrectableReadCount : 0UL;
        public ulong LastUncorrectableReadWordAddress => Nvm != null ? Nvm.LastUncorrectableReadWordAddress : 0UL;
        public ulong LastUncorrectableReadAddress => Nvm != null ? Nvm.LastUncorrectableReadAddress : 0UL;
        public ulong LastUncorrectableReadPC => Nvm != null ? Nvm.LastUncorrectableReadPC : 0UL;
        public bool IsWordUncorrectable(long offset) => Nvm != null && Nvm.IsWordUncorrectable(offset);
        public bool IsAddressUncorrectable(ulong busAddress) => Nvm != null && Nvm.IsAddressUncorrectable(busAddress);
        public void MarkWordUncorrectable(long offset) { Nvm?.MarkWordUncorrectable(offset); }
        public void ClearUncorrectableWord(long offset) { Nvm?.ClearUncorrectableWord(offset); }
        public void ClearUncorrectableWords() { Nvm?.ClearUncorrectableWords(); }
        public string UncorrectableWordsToString() => Nvm != null ? Nvm.UncorrectableWordsToString() : string.Empty;
        public string FaultUncorrectableWordsToString() => Nvm != null ? Nvm.FaultUncorrectableWordsToString() : string.Empty;
        public string UncorrectableReadsToString() => Nvm != null ? Nvm.UncorrectableReadsToString() : string.Empty;
        public void ClearUncorrectableReadLog() { Nvm?.ClearUncorrectableReadLog(); }

        public bool PreserveCountersAcrossReset
        {
            get { return Nvm != null && Nvm.PreserveCountersAcrossReset; }
            set { if(Nvm != null) { Nvm.PreserveCountersAcrossReset = value; } }
        }

        // No shadow/diff engine: these are inert.
        public int DiffLookahead { get; set; }
        public bool SkipShadowScan { get; set; }
        public bool PassthroughMode { get; set; }
        public void InvalidateShadow() { }

        // No execution-trace ring buffer on this controller.
        public bool WriteTraceEnabled
        {
            get { return Nvm != null && Nvm.WriteTraceEnabled; }
            set { if(Nvm != null) { Nvm.WriteTraceEnabled = value; } }
        }
        public bool WriteTraceWidthExplicit => Nvm != null && Nvm.WriteTraceWidthExplicit;
        public int WriteTraceCount { get { return Nvm != null ? Nvm.WriteTraceCount : 0; } }
        public string WriteTraceToString() { return Nvm != null ? Nvm.WriteTraceToString() : string.Empty; }
        public void WriteTraceClear() { Nvm?.WriteTraceClear(); }
        public bool EraseTraceEnabled
        {
            get { return Nvm != null && Nvm.EraseTraceEnabled; }
            set { if(Nvm != null) { Nvm.EraseTraceEnabled = value; } }
        }
        public int EraseTraceCount { get { return Nvm != null ? Nvm.EraseTraceCount : 0; } }
        public string EraseTraceToString() { return Nvm != null ? Nvm.EraseTraceToString() : string.Empty; }
        public void EraseTraceClear() { Nvm?.EraseTraceClear(); }

        // Read-fault injection is modelled by NVMemory (CPU reads flow through
        // the peripheral), so forward directly.
        public bool ReadFaultEnabled
        {
            get { return Nvm != null && Nvm.ReadFaultEnabled; }
            set { if(Nvm != null) { Nvm.ReadFaultEnabled = value; } }
        }

        public long ReadFaultAddress
        {
            get { return Nvm != null ? Nvm.ReadFaultAddress : -1L; }
            set { if(Nvm != null) { Nvm.ReadFaultAddress = value; } }
        }

        public uint ReadFaultSeed
        {
            get { return Nvm != null ? Nvm.ReadFaultSeed : 0U; }
            set { if(Nvm != null) { Nvm.ReadFaultSeed = value; } }
        }

        public int ReadFaultBitFlips
        {
            get { return Nvm != null ? Nvm.ReadFaultBitFlips : 1; }
            set { if(Nvm != null) { Nvm.ReadFaultBitFlips = value; } }
        }

        public bool ReadFaultFired
        {
            get { return Nvm != null && Nvm.ReadFaultFired; }
            set { if(Nvm != null) { Nvm.ReadFaultFired = value; } }
        }

        public ulong ReadFaultSkipCount
        {
            get { return Nvm != null ? Nvm.ReadFaultSkipCount : 0UL; }
            set { if(Nvm != null) { Nvm.ReadFaultSkipCount = value; } }
        }

        public ulong ReadFaultTotalReads
        {
            get { return Nvm != null ? Nvm.ReadFaultTotalReads : 0UL; }
            set { if(Nvm != null) { Nvm.ReadFaultTotalReads = value; } }
        }

        public PersistentReadObserver ReadObserver => Nvm != null ? Nvm.ReadObserver : null;

        public void BeginFirstReadObservation(ICPU cpu = null)
        {
            if(Nvm != null)
            {
                if(Nvm.ProgramAddressBase == 0UL && NvmBaseAddress > 0)
                {
                    Nvm.ProgramAddressBase = (ulong)NvmBaseAddress;
                }
                Nvm.BeginFirstReadObservation(cpu);
            }
        }

        public void StopFirstReadObservation()
        {
            Nvm?.StopFirstReadObservation();
        }

        public PersistentReadSetTracker ReadSetTracker => Nvm != null ? Nvm.ReadSetTracker : null;

        public void BeginReadSetTracking(ICPU cpu = null)
        {
            Nvm?.BeginReadSetTracking(cpu);
        }

        public void StopReadSetTracking(ICPU cpu = null)
        {
            Nvm?.StopReadSetTracking(cpu);
        }

        private void ExecuteIfWriteCommand()
        {
            var isWrite = commandRegisterValue == WriteCommandValue;
            var isSectorErase = commandRegisterValue == EraseCommandValue;
            var isWordErase = commandRegisterValue == EraseWordCommandValue;
            if(!isWrite && !isSectorErase && !isWordErase)
            {
                return;
            }

            if(WriteInProgress)
            {
                return;
            }
            commandExecutions++;
            statusRegisterValue = 0U;
            registers[StatusRegisterOffset] = statusRegisterValue;

            if(Nvm == null)
            {
                illegalOperation = true;
                return;
            }

            // Cross-suppression: if any fault has already fired (write or erase fault on
            // the underlying NVMemory, or a command-drop fault on this controller),
            // silently drop all subsequent commands.  This matches the behavior of
            // NRF52NVMC and STM32F4FlashController which suppress all operations
            // after AnyFaultFired.
            if(Nvm.AnyFaultFired || commandFaultFired)
            {
                statusRegisterValue = SuccessStatusValue;
                registers[StatusRegisterOffset] = statusRegisterValue;
                return;
            }

            if(!TryNormalizeAddress((long)addressRegisterValue, out var nvmOffset))
            {
                statusRegisterValue = SuccessStatusValue;
                illegalOperation = false;
                registers[StatusRegisterOffset] = statusRegisterValue;
                return;
            }
            if(commandFaultMode == 1 && commandExecutions == faultAtCommandExecution)
            {
                commandFaultFired = true;
                statusRegisterValue = SuccessStatusValue;
                illegalOperation = false;
                registers[StatusRegisterOffset] = statusRegisterValue;
                return;
            }
            if(Nvm.ProgramAddressBase == 0UL && NvmBaseAddress > 0)
            {
                Nvm.ProgramAddressBase = (ulong)NvmBaseAddress;
            }
            if(isWrite)
            {
                Nvm.WriteDoubleWord(nvmOffset, dataRegisterValue);
            }
            else if(isSectorErase)
            {
                var sectorLen = PageSize > 0 ? PageSize : 0x1000;
                Nvm.EraseSector(nvmOffset, sectorLen);
            }
            else
            {
                Nvm.EraseWord(nvmOffset);
            }
            statusRegisterValue = SuccessStatusValue;
            illegalOperation = false;

            registers[StatusRegisterOffset] = statusRegisterValue;
        }

        private bool TryNormalizeAddress(long address, out long normalized)
        {
            if(Nvm == null)
            {
                normalized = address;
                return true;
            }

            if(address >= 0 && address < Nvm.Size)
            {
                normalized = address;
                return true;
            }

            if(address >= NvmBaseAddress && address < NvmBaseAddress + Nvm.Size)
            {
                normalized = address - NvmBaseAddress;
                return true;
            }

            var nvReadBase = NvmBaseAddress + NvReadOffset;
            if(address >= nvReadBase && address < nvReadBase + Nvm.Size)
            {
                normalized = address - nvReadBase;
                return true;
            }

            normalized = 0;
            return false;
        }

        private readonly Dictionary<long, uint> registers = new Dictionary<long, uint>();

        private uint commandRegisterValue;
        private uint statusRegisterValue;
        private uint addressRegisterValue;
        private uint dataRegisterValue;

        private bool illegalOperation;
        private ulong commandExecutions;
        private ulong faultAtCommandExecution;
        private bool commandFaultFired;
        private int commandFaultMode;

        private const long MinControllerWindowSize = 0x24;
    }
}
