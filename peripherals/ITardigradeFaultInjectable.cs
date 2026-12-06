// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Text;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Core;
using Antmicro.Renode.Logging.Profiling;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    // Device lifetime counters are independent of the fault-point counters and
    // their reset, tracking and trace gates.
    public sealed class FlashWear
    {
        public bool Enabled { get; private set; }
        public uint Endurance { get; private set; }
        public bool FailureEnabled => Endurance != 0;
        public string FirstFailure { get; private set; } = string.Empty;
        public ulong ObservedErases { get; private set; }
        public ulong EraseFailures { get; private set; }
        public ulong ProgramFailures { get; private set; }

        public void Configure(uint endurance, uint seed)
        {
            Enabled = true;
            Endurance = endurance;
            this.seed = seed;
            units.Clear();
            worn.Clear();
            BeginObservation();
        }

        public void BeginObservation()
        {
            FirstFailure = string.Empty;
            ObservedErases = EraseFailures = ProgramFailures = 0;
        }

        public static ulong IssuingPc(IBusPeripheral device)
        {
            var machine = device.GetMachine();
            return machine.GetSystemBus(device).TryGetCurrentCPU(out var cpu) && cpu != null
                ? cpu.PC.RawValue : 0UL;
        }

        public bool RecordErase(long offset, int size, ulong pc, int unitSize = 0)
        {
            if(!Enabled || size <= 0)
            {
                return false;
            }
            bool failed = false;
            int stride = unitSize > 0 ? unitSize : size;
            for(long position = offset; position < offset + size; position += stride)
            {
                int length = (int)Math.Min(stride, offset + size - position);
                var key = Tuple.Create(position, length);
                if(!units.TryGetValue(key, out var unit))
                {
                    unit = new Unit(position, length);
                    units.Add(key, unit);
                }
                unit.Count++;
                ObservedErases++;
                unit.PCs.TryGetValue(pc, out var count);
                unit.PCs[pc] = count + 1;
                if(FailureEnabled && unit.Count > Endurance)
                {
                    EraseFailures++;
                    if(unit.Count == (ulong)Endurance + 1)
                    {
                        worn.Add(unit);
                    }
                    ObserveFailure("erase", unit, position, pc);
                    failed = true;
                }
            }
            return failed;
        }

        public bool RejectProgram(long offset, int size, ulong pc)
        {
            foreach(var unit in worn)
            {
                if(offset < unit.Offset + unit.Size && unit.Offset < offset + size)
                {
                    ProgramFailures++;
                    ObserveFailure("program", unit, offset, pc);
                    return true;
                }
            }
            return false;
        }

        public byte[] ErasedBytes(long offset, int size, byte fill)
        {
            var data = new byte[size];
            for(int i = 0; i < size; i++)
            {
                data[i] = fill;
            }
            ApplyStuckBits(offset, data);
            return data;
        }

        public void ApplyStuckBits(long offset, byte[] data)
        {
            foreach(var unit in worn)
            {
                long start = Math.Max(offset, unit.Offset);
                long end = Math.Min(offset + data.Length, unit.Offset + unit.Size);
                // A stable stuck-zero bit in one byte of each four-byte word.
                uint pattern = unchecked(seed + (uint)unit.Offset * 2654435761U + (uint)unit.Size);
                pattern = unchecked((pattern ^ (pattern >> 16)) * 2246822519U);
                int lane = (int)(pattern & 3);
                byte mask = (byte)~(1 << (int)((pattern >> 5) & 7));
                for(long address = start + ((unit.Offset + lane - start) & 3); address < end; address += 4)
                {
                    data[address - offset] &= mask;
                }
            }
        }

        // One row per erase unit and issuing PC. Addresses are device-relative.
        public string CountsToString()
        {
            var result = new StringBuilder();
            foreach(var unit in units.Values)
            {
                foreach(var entry in unit.PCs)
                {
                    result.AppendFormat(System.Globalization.CultureInfo.InvariantCulture,
                        "{0},{1},{2},{3}\n", unit.Offset, unit.Size, entry.Key, entry.Value);
                }
            }
            return result.ToString();
        }

        private void ObserveFailure(string operation, Unit unit, long offset, ulong pc)
        {
            if(FirstFailure.Length == 0)
            {
                FirstFailure = FormattableString.Invariant($"{operation},{unit.Offset},{unit.Size},{unit.Count},{offset},{pc}");
            }
        }

        private sealed class Unit
        {
            public Unit(long offset, int size)
            {
                Offset = offset;
                Size = size;
            }

            public readonly long Offset;
            public readonly int Size;
            public ulong Count;
            public readonly Dictionary<ulong, ulong> PCs = new Dictionary<ulong, ulong>();
        }

        private uint seed;
        private readonly Dictionary<Tuple<long, int>, Unit> units = new Dictionary<Tuple<long, int>, Unit>();
        private readonly List<Unit> worn = new List<Unit>();
    }

    // The runner opens this clock while the CPU is paused at recovery reset.
    // Operation indices belong to the same device counters as the data trace.
    public sealed class RecoveryTraceTimes
    {
        public void Begin(Core.IMachine owner)
        {
            writes.Clear();
            erases.Clear();
            machine = owner;
            startUs = machine.LocalTimeSource.ElapsedVirtualTime.TotalMicroseconds;
        }

        public void End()
        {
            machine = null;
        }

        public void Record(bool erase, ulong index)
        {
            if(machine != null)
            {
                var times = erase ? erases : writes;
                times[index] = machine.LocalTimeSource.ElapsedVirtualTime.TotalMicroseconds - startUs;
            }
        }

        public double Microseconds(bool erase, ulong index)
        {
            double value;
            return (erase ? erases : writes).TryGetValue(index, out value) ? value : -1;
        }

        private Core.IMachine machine;
        private double startUs;
        private readonly Dictionary<ulong, double> writes = new Dictionary<ulong, double>();
        private readonly Dictionary<ulong, double> erases = new Dictionary<ulong, double>();
    }

    // Observes the first CPU read of persistent memory during a boot.
    // Wall-clock time accumulates only while inside emulation RunFor slices
    // (via EnterRunFor / ExitRunFor) so inter-slice harness polling overhead
    // is never double-counted in pre-first-read time.
    public sealed class PersistentReadObserver
    {
        public bool Enabled { get; private set; }
        public bool Observed { get; private set; }
        public double WallMicroseconds { get; private set; }
        public double VirtualMicroseconds { get; private set; }
        public ulong Address { get; private set; }
        public long Offset { get; private set; } = -1;
        public int Width { get; private set; }
        public ulong PC { get; private set; }
        public string Operation { get; private set; } = string.Empty;
        public ulong Instructions { get; private set; }

        public void Begin(Core.IMachine owner)
        {
            machine = owner;
            Enabled = true;
            Observed = false;
            WallMicroseconds = 0.0;
            VirtualMicroseconds = 0.0;
            Address = 0;
            Offset = -1;
            Width = 0;
            PC = 0;
            Operation = string.Empty;
            Instructions = 0;
            startVirtualUs = owner != null
                ? owner.LocalTimeSource.ElapsedVirtualTime.TotalMicroseconds
                : 0.0;
            accumulatedTicks = 0;
            inRunFor = false;
            runForStartTicks = 0;
            startInstructionsValid = false;
            startInstructions = 0;
        }

        public void Stop()
        {
            ExitRunFor();
            Enabled = false;
            machine = null;
        }

        public void EnterRunFor()
        {
            if(!Enabled || Observed || inRunFor)
            {
                return;
            }
            inRunFor = true;
            runForStartTicks = System.Diagnostics.Stopwatch.GetTimestamp();
        }

        public void ExitRunFor()
        {
            if(!inRunFor)
            {
                return;
            }
            if(Enabled && !Observed)
            {
                var elapsed = System.Diagnostics.Stopwatch.GetTimestamp() - runForStartTicks;
                if(elapsed > 0)
                {
                    accumulatedTicks += elapsed;
                }
            }
            inRunFor = false;
            runForStartTicks = 0;
        }

        public void CaptureStartInstructions(ICPU cpu)
        {
            ulong executed;
            if(TryReadExecutedInstructions(cpu, out executed))
            {
                startInstructions = executed;
                startInstructionsValid = true;
            }
            else
            {
                startInstructions = 0;
                startInstructionsValid = false;
            }
        }

        public bool Record(long offset, ulong busAddress, int width, ulong pc, string operation, ICPU cpu = null)
        {
            if(!Enabled || Observed)
            {
                return false;
            }
            long totalTicks = accumulatedTicks;
            if(inRunFor)
            {
                var currentTicks = System.Diagnostics.Stopwatch.GetTimestamp() - runForStartTicks;
                if(currentTicks > 0)
                {
                    totalTicks += currentTicks;
                }
            }
            Observed = true;
            WallMicroseconds = (totalTicks * 1000000.0) / System.Diagnostics.Stopwatch.Frequency;
            if(machine != null)
            {
                var deltaUs = machine.LocalTimeSource.ElapsedVirtualTime.TotalMicroseconds - startVirtualUs;
                VirtualMicroseconds = deltaUs > 0.0 ? deltaUs : 0.0;
            }
            Offset = offset;
            Address = busAddress;
            Width = width;
            PC = pc;
            Operation = string.IsNullOrEmpty(operation) ? "read" : operation;
            ulong executed;
            if(TryReadExecutedInstructions(cpu, out executed))
            {
                Instructions = (startInstructionsValid && executed >= startInstructions)
                    ? (executed - startInstructions)
                    : executed;
            }
            else
            {
                Instructions = 0;
            }
            return true;
        }

        public static bool TryRecordXipAtPc(PersistentReadObserver observer, ICPU cpu, long baseAddress, long size)
        {
            if(observer == null || !observer.Enabled || observer.Observed || cpu == null || size <= 0)
            {
                return false;
            }
            ulong pc;
            try
            {
                pc = cpu.PC.RawValue;
            }
            catch
            {
                return false;
            }
            if(baseAddress < 0)
            {
                return false;
            }
            var start = (ulong)baseAddress;
            var end = start + (ulong)size;
            if(pc >= start && pc < end)
            {
                return observer.Record((long)(pc - start), pc, 2, pc, "insn_fetch", cpu);
            }
            return false;
        }

        public static bool TryRecordMemoryAccessRead(
            PersistentReadObserver observer, Core.IMachine machine, IBusPeripheral owner,
            MemoryOperation operation, ulong pc, long offset, ulong busAddress, uint width)
        {
            if(observer == null || !observer.Enabled || observer.Observed)
            {
                return false;
            }
            if(operation != MemoryOperation.MemoryRead
               && operation != MemoryOperation.MemoryIORead
               && operation != MemoryOperation.InsnFetch)
            {
                return false;
            }
            var accessWidth = Math.Max(1, (int)Math.Min(width == 0 ? 1u : width, (uint)sizeof(ulong)));
            var opName = operation == MemoryOperation.InsnFetch ? "insn_fetch" : "read";
            ICPU cpu = null;
            if(machine != null && owner != null)
            {
                try
                {
                    var bus = machine.GetSystemBus(owner);
                    if(bus != null)
                    {
                        bus.TryGetCurrentCPU(out cpu);
                    }
                }
                catch
                {
                    cpu = null;
                }
            }
            return observer.Record(offset, busAddress, accessWidth, pc, opName, cpu);
        }

        private static bool TryReadExecutedInstructions(ICPU cpu, out ulong executed)
        {
            executed = 0;
            if(cpu == null)
            {
                return false;
            }
            try
            {
                var prop = cpu.GetType().GetProperty("ExecutedInstructions");
                if(prop == null)
                {
                    return false;
                }
                var val = prop.GetValue(cpu, null);
                if(val == null)
                {
                    return false;
                }
                executed = Convert.ToUInt64(val);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private Core.IMachine machine;
        private double startVirtualUs;
        private long accumulatedTicks;
        private bool inRunFor;
        private long runForStartTicks;
        private bool startInstructionsValid;
        private ulong startInstructions;
    }

    public interface ITardigradeFaultInjectable
    {
        IMemory Flash { get; }
        long FlashBaseAddress { get; set; }
        long FlashSize { get; set; }
        int PageSize { get; set; }
        byte EraseFill { get; set; }

        ulong TotalWordWrites { get; set; }
        ulong FaultAtWordWrite { get; set; }
        bool FaultFired { get; set; }
        bool PerWriteAccurate { get; }

        ulong TotalPageErases { get; set; }
        ulong FaultAtPageErase { get; set; }
        bool EraseFaultFired { get; set; }

        bool AnyFaultFired { get; }
        bool FaultRequiresImmediateStop { get; }
        bool DriverErrorFired { get; set; }
        uint LastFaultAddress { get; set; }
        ulong LastFaultPC { get; set; }
        byte[] FaultFlashSnapshot { get; set; }

        int WriteFaultMode { get; set; }
        int EraseFaultMode { get; set; }
        uint CorruptionSeed { get; set; }

        int DiffLookahead { get; set; }
        bool SkipShadowScan { get; set; }
        bool PassthroughMode { get; set; }
        void InvalidateShadow();

        bool WriteTraceEnabled { get; set; }
        // True when every newly emitted trace record carries an explicit,
        // replay-safe operation width.  Archived three-column compatibility
        // is advertised separately by an optional LegacyWriteTraceWidth
        // property and otherwise fails closed.
        bool WriteTraceWidthExplicit { get; }
        int WriteTraceCount { get; }
        string WriteTraceToString();
        void WriteTraceClear();
        bool EraseTraceEnabled { get; set; }
        int EraseTraceCount { get; }
        string EraseTraceToString();
        void EraseTraceClear();

        // Read-fault injection: one-shot transient read corruption.
        // NVM content is unchanged; only the value returned to the CPU
        // on the first matching read is corrupted.
        //
        // Important: this only works when CPU reads flow through the
        // fault-injectable peripheral itself (for example via
        // IDoubleWordPeripheral/IMemory interception). Fast-path targets that
        // expose flash through a backing MappedMemory can implement these
        // properties, but the engine should still skip read faults if the CPU
        // bypasses the peripheral on reads.
        bool ReadFaultEnabled { get; set; }
        long ReadFaultAddress { get; set; }
        uint ReadFaultSeed { get; set; }
        int ReadFaultBitFlips { get; set; }
        bool ReadFaultFired { get; set; }
        ulong ReadFaultSkipCount { get; set; }
        ulong ReadFaultTotalReads { get; set; }
    }
}
