// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Antmicro.Migrant;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Core;
using Antmicro.Renode.Logging.Profiling;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    public sealed class CpuMemoryAccessHook
    {
        public void Set(ICPUWithMemoryAccessHooks cpu, MemoryAccessHook hook,
            Func<ulong, ulong, bool> observesRange, Func<bool> observesReads)
        {
            if(!(cpu is TranslationCPU translationCpu))
            {
                cpu.SetHookAtMemoryAccess(hook);
                return;
            }
            if(translationCpu.OnPossessedThread)
            {
                Set(translationCpu, hook, observesRange, observesReads, outsideExecution: false);
            }
            else
            {
                var machine = translationCpu.GetMachine();
                // A peer CPU can install this hook through a shared register.
                // Keep its programming windows on the conservative path too.
                var outsideExecution = !machine.SystemBus.GetCPUs().Any(otherCpu => otherCpu.OnPossessedThread);
                // Quiesce this CPU before touching its native caches, including
                // monitor commands received while the machine is running.
                using(machine.ObtainPausedState(true))
                {
                    Set(translationCpu, hook, observesRange, observesReads, outsideExecution);
                }
            }
        }

        private void Set(TranslationCPU translationCpu, MemoryAccessHook hook,
            Func<ulong, ulong, bool> observesRange, Func<bool> observesReads, bool outsideExecution)
        {
            if(!intervals.TryGetValue(translationCpu, out var interval))
            {
                interval = new Interval();
                intervals.Add(translationCpu, interval);
            }
            if(hook == null)
            {
                interval.Installed = false;
                translationCpu.SetHookAtMemoryAccess(null);
                return;
            }
            var installing = !interval.Installed;
            if(installing)
            {
                // An in-CPU installation must include the executing block.
                // Keep this policy until the hook is removed.
                interval.UnobservedBlocksPossible = !outsideExecution;
                interval.Installed = true;
            }
            // Clean intervals use the model callback directly, just as a
            // hook installed before the first translation does in the CPU.
            var installedHook = hook;
            if(interval.UnobservedBlocksPossible)
            {
                var pageMask = ~((ulong)translationCpu.PageSize - 1);
                var protectsFetchedPages = translationCpu is CortexM;
                installedHook = (pc, operation, virtualAddress, physicalAddress, width, value) =>
                {
                    // Cortex-M links fetched code pages with TLB_NOTDIRTY before
                    // executing them, so their stores already take the slow path.
                    // Keep eviction at a page's final halfword: a Thumb-2 fetch
                    // can fault on its second page before the first is linked.
                    // Other CPUs and address translations retain fetch eviction.
                    var requiresInvalidation = operation != MemoryOperation.InsnFetch
                        || !protectsFetchedPages || virtualAddress != physicalAddress
                        // Code protection leaves fast reads enabled. Retain
                        // eviction while data reads are tracked or faulted.
                        || observesReads()
                        || (virtualAddress & pageMask) != ((virtualAddress + width - 1) & pageMask)
                        || ((virtualAddress + width - 1) & ~pageMask) >= ~pageMask - 1;
                    // A data read can fill a fast-writable entry too, including
                    // when code translated with a hook performs that read.
                    // A crossing access can populate an observed page even when
                    // its first byte lies outside the region. Check whole pages
                    // so partial-page regions cannot retain a cached entry either.
                    if(requiresInvalidation && (observesRange(physicalAddress & pageMask, (physicalAddress + width - 1) | ~pageMask)
                        || (virtualAddress != physicalAddress
                            && observesRange(virtualAddress & pageMask, (virtualAddress + width - 1) | ~pageMask))))
                    {
                        // The page API clears current_tb even on the CPU thread.
                        // Keep the executing block available for read classification
                        // and exception/restart handling. This also covers accesses
                        // spanning multiple pages without retaining either entry.
                        translationCpu.FlushTlb();
                    }
                    hook(pc, operation, virtualAddress, physicalAddress, width, value);
                };
            }
            translationCpu.SetHookAtMemoryAccess(installedHook);
            if(installing && outsideExecution)
            {
                // No block is executing while the machine is paused. Clear
                // immediately after enabling hooked code generation, once
                // for this interval, without a restart or deferred clearing.
                translationCpu.ClearTranslationCache();
            }
            if(interval.UnobservedBlocksPossible && (installing || observesReads()))
            {
                // Existing fast-read entries must also be dropped when a
                // conservative interval gains a read-observation reason.
                translationCpu.FlushTlb();
            }
        }

        private sealed class Interval
        {
            public bool Installed;
            public bool UnobservedBlocksPossible = true;
        }

        private readonly Dictionary<TranslationCPU, Interval> intervals = new Dictionary<TranslationCPU, Interval>();

        public static bool Overlaps(ulong first, ulong last, ulong regionStart, ulong regionSize)
        {
            if(first > last)
            {
                return Overlaps(first, ulong.MaxValue, regionStart, regionSize)
                    || Overlaps(0, last, regionStart, regionSize);
            }
            return regionSize != 0 && regionStart <= last
                && (first <= regionStart || first - regionStart < regionSize);
        }
    }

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

    public static class MramFaults
    {
        public static void ApplyCorruptedTornWord(byte[] wordBytes, ulong writeIndex,
            long wordOffset, uint seedValue)
        {
            // Bit positions must fit in an Int32. The seed arithmetic wraps at 32 bits.
            var totalBits = checked(wordBytes.Length * 8);
            if(totalBits == 0)
            {
                return;
            }
            var seed = seedValue != 0 ? seedValue : 0x5A3C96A5u;
            seed ^= unchecked((uint)writeIndex * 2654435761u);
            seed ^= unchecked((uint)wordOffset * 2246822519u);
            if(seed == 0)
            {
                seed = 0x9E3779B9u;
            }
            seed = unchecked(seed * 1103515245u + 12345u);
            var flipCount = Math.Min(totalBits, 3 + (int)(seed % 3u));
            var flipped = new bool[totalBits];
            for(var i = 0; i < flipCount; i++)
            {
                seed = unchecked(seed * 1103515245u + 12345u);
                var bitPos = (int)(seed % (uint)totalBits);
                while(flipped[bitPos])
                {
                    bitPos = (bitPos + 1) % totalBits;
                }
                flipped[bitPos] = true;
                wordBytes[bitPos / 8] ^= (byte)(1 << (bitPos % 8));
            }
        }
    }

    // Opt-in wear of one program unit by its number of completed programs:
    // past CorrectableAfter programs a read of the unit is ECC-corrected, past
    // UncorrectableAfter the unit reads uncorrectable. The counts are campaign
    // controls for a plausible failure mode; no part's datasheet specifies
    // them. Counts are device lifetime state and survive a machine reset.
    public sealed class WordWear
    {
        public bool Enabled { get; private set; }
        public uint CorrectableAfter { get; private set; }
        public uint UncorrectableAfter { get; private set; }
        public ulong CorrectableReads { get; private set; }
        public int CorrectableUnits { get; private set; }

        public void Configure(uint correctableAfter, uint uncorrectableAfter)
        {
            if(correctableAfter == 0 || uncorrectableAfter < correctableAfter)
            {
                throw new ArgumentException(
                    "word wear needs 1 <= correctable_after <= uncorrectable_after");
            }
            CorrectableAfter = correctableAfter;
            UncorrectableAfter = uncorrectableAfter;
            Enabled = true;
            Clear();
        }

        public void Disable()
        {
            Enabled = false;
            Clear();
        }

        // Forget every count: the start of a new device life.
        public void Clear()
        {
            counts.Clear();
            CorrectableReads = 0;
            CorrectableUnits = 0;
        }

        public uint Count(long unitOffset)
        {
            uint count;
            return counts.TryGetValue(unitOffset, out count) ? count : 0U;
        }

        // Counts one completed program of the unit. Returns true when the
        // unit now reads uncorrectable.
        public bool RecordProgram(long unitOffset)
        {
            if(!Enabled)
            {
                return false;
            }
            var before = Count(unitOffset);
            var after = before == uint.MaxValue ? before : before + 1;
            counts[unitOffset] = after;
            var wasCorrectable = before > CorrectableAfter && before <= UncorrectableAfter;
            var isCorrectable = after > CorrectableAfter && after <= UncorrectableAfter;
            if(isCorrectable && !wasCorrectable)
            {
                CorrectableUnits++;
            }
            else if(wasCorrectable && !isCorrectable)
            {
                CorrectableUnits--;
            }
            return after > UncorrectableAfter;
        }

        public bool IsCorrectable(long unitOffset)
        {
            var count = Count(unitOffset);
            return Enabled && count > CorrectableAfter && count <= UncorrectableAfter;
        }

        public bool IsUncorrectable(long unitOffset)
        {
            return Enabled && Count(unitOffset) > UncorrectableAfter;
        }

        // A CPU read of [offset, offset + size) with the given unit size.
        // Counts a CPU read that returns ECC-corrected data. A read that
        // touches a unit marked uncorrectable faults instead and returns
        // nothing, so it is not counted whatever the other units' counts are.
        public void NoteCpuRead(long offset, int size, long unitSize, Func<long, bool> isMarkedUncorrectable)
        {
            if(!Enabled || CorrectableUnits == 0 || size <= 0 || unitSize <= 0)
            {
                return;
            }
            var first = offset - (offset % unitSize);
            var last = (offset + size - 1) - ((offset + size - 1) % unitSize);
            var corrected = false;
            for(var unit = first; unit <= last; unit += unitSize)
            {
                if(isMarkedUncorrectable != null && isMarkedUncorrectable(unit))
                {
                    return;
                }
                corrected |= IsCorrectable(unit);
            }
            if(corrected)
            {
                CorrectableReads++;
            }
        }

        // One "offset:count:state" line per unit past CorrectableAfter, by
        // ascending offset; state is correctable or uncorrectable.
        public string WornToString()
        {
            var result = new StringBuilder();
            foreach(var entry in counts.OrderBy(pair => pair.Key))
            {
                if(entry.Value <= CorrectableAfter)
                {
                    continue;
                }
                result.AppendFormat(System.Globalization.CultureInfo.InvariantCulture,
                    "{0}:{1}:{2}\n", entry.Key, entry.Value,
                    entry.Value > UncorrectableAfter ? "uncorrectable" : "correctable");
            }
            return result.ToString();
        }

        private readonly Dictionary<long, uint> counts = new Dictionary<long, uint>();
    }

    // The runner opens this clock while the CPU is paused at recovery reset.
    // Operation indices belong to the same device counters as the data trace.
    public sealed class RecoveryTraceTimes
    {
        public void Begin(Core.IMachine owner, double priorElapsedUs = 0.0)
        {
            writes.Clear();
            erases.Clear();
            machine = owner;
            startUs = machine.LocalTimeSource.ElapsedVirtualTime.TotalMicroseconds - priorElapsedUs;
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

    // Shared helper for sorting, merging, and querying device-relative byte
    // offset ranges on PersistentReadObserver and PersistentReadSetTracker.
    internal static class ObservedRangeHelper
    {
        public static void ParseSpec(string spec, out long[] starts, out long[] ends)
        {
            if(string.IsNullOrWhiteSpace(spec))
            {
                starts = null;
                ends = null;
                return;
            }
            var raw = new List<KeyValuePair<long, long>>();
            var tokens = spec.Split(new[] { '\n', '\r', ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
            foreach(var rawToken in tokens)
            {
                var token = rawToken.Trim();
                if(token.Length == 0)
                {
                    continue;
                }
                var colon = token.IndexOf(':');
                if(colon <= 0 || colon >= token.Length - 1)
                {
                    continue;
                }
                long offset;
                long length;
                if(!TryParseInt64(token.Substring(0, colon).Trim(), out offset)
                   || !TryParseInt64(token.Substring(colon + 1).Trim(), out length))
                {
                    continue;
                }
                if(length <= 0)
                {
                    continue;
                }
                if(offset < 0)
                {
                    length += offset;
                    offset = 0;
                }
                if(length > 0)
                {
                    raw.Add(new KeyValuePair<long, long>(offset, offset + length));
                }
            }
            Merge(raw, out starts, out ends);
        }

        public static void AddRange(
            ref long[] starts, ref long[] ends, long offset, long length)
        {
            if(length <= 0)
            {
                return;
            }
            if(offset < 0)
            {
                length += offset;
                offset = 0;
            }
            if(length <= 0)
            {
                return;
            }
            var raw = new List<KeyValuePair<long, long>>();
            if(starts != null && ends != null)
            {
                for(int i = 0; i < starts.Length; i++)
                {
                    raw.Add(new KeyValuePair<long, long>(starts[i], ends[i]));
                }
            }
            raw.Add(new KeyValuePair<long, long>(offset, offset + length));
            Merge(raw, out starts, out ends);
        }

        public static bool Overlaps(long[] starts, long[] ends, long offset, long length)
        {
            if(starts == null || starts.Length == 0)
            {
                return true;
            }
            if(length <= 0)
            {
                return false;
            }
            long end = offset + length;
            for(int i = 0; i < starts.Length; i++)
            {
                if(offset < ends[i] && end > starts[i])
                {
                    return true;
                }
            }
            return false;
        }

        public static bool Contains(long[] starts, long[] ends, long offset, long length)
        {
            if(starts == null || starts.Length == 0)
            {
                return true;
            }
            if(length <= 0)
            {
                return true;
            }
            long end = offset + length;
            // Ranges are sorted and merged (disjoint and non-adjacent), so
            // [offset, end) is fully covered iff a single merged range covers it.
            for(int i = 0; i < starts.Length; i++)
            {
                if(offset >= starts[i] && end <= ends[i])
                {
                    return true;
                }
            }
            return false;
        }

        private static void Merge(
            List<KeyValuePair<long, long>> raw, out long[] starts, out long[] ends)
        {
            if(raw.Count == 0)
            {
                starts = null;
                ends = null;
                return;
            }
            raw.Sort((a, b) =>
            {
                int cmp = a.Key.CompareTo(b.Key);
                return cmp != 0 ? cmp : a.Value.CompareTo(b.Value);
            });
            var mergedStarts = new List<long>(raw.Count);
            var mergedEnds = new List<long>(raw.Count);
            long curStart = raw[0].Key;
            long curEnd = raw[0].Value;
            for(int i = 1; i < raw.Count; i++)
            {
                var nextStart = raw[i].Key;
                var nextEnd = raw[i].Value;
                if(nextStart <= curEnd)
                {
                    if(nextEnd > curEnd)
                    {
                        curEnd = nextEnd;
                    }
                }
                else
                {
                    mergedStarts.Add(curStart);
                    mergedEnds.Add(curEnd);
                    curStart = nextStart;
                    curEnd = nextEnd;
                }
            }
            mergedStarts.Add(curStart);
            mergedEnds.Add(curEnd);
            starts = mergedStarts.ToArray();
            ends = mergedEnds.ToArray();
        }

        private static bool TryParseInt64(string text, out long value)
        {
            if(text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return long.TryParse(
                    text.Substring(2),
                    System.Globalization.NumberStyles.HexNumber,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out value);
            }
            return long.TryParse(
                text,
                System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture,
                out value);
        }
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
        public double HostClockWaitMicroseconds { get; private set; }
        public double PreFirstReadHostClockWaitMicroseconds { get; private set; }
        public double VirtualMicroseconds { get; private set; }
        public ulong Address { get; private set; }
        public long Offset { get; private set; } = -1;
        public int Width { get; private set; }
        public ulong PC { get; private set; }
        public string Operation { get; private set; } = string.Empty;
        public ulong Instructions { get; private set; }
        public bool HasObservedRanges => observedRangeStarts != null && observedRangeStarts.Length > 0;
        public bool AdvanceImmediately
        {
            get => advanceImmediatelyOverrideSet ? advanceImmediatelyOverrideValue : ReadAdvanceImmediately();
            set
            {
                advanceImmediatelyOverrideSet = true;
                advanceImmediatelyOverrideValue = value;
            }
        }

        public void ClearObservedRanges()
        {
            observedRangeStarts = null;
            observedRangeEnds = null;
        }

        public void SetObservedRanges(string rangesSpec)
        {
            ObservedRangeHelper.ParseSpec(rangesSpec, out observedRangeStarts, out observedRangeEnds);
        }

        public void AddObservedRange(long offset, long length)
        {
            ObservedRangeHelper.AddRange(ref observedRangeStarts, ref observedRangeEnds, offset, length);
        }

        public bool OverlapsObservedRange(long offset, long length)
        {
            return ObservedRangeHelper.Overlaps(observedRangeStarts, observedRangeEnds, offset, length);
        }

        public void Begin(Core.IMachine owner)
        {
            UnsubscribeSinksReported();
            lock(stateLock)
            {
                machine = owner;
                Enabled = true;
                Observed = false;
                WallMicroseconds = 0.0;
                HostClockWaitMicroseconds = 0.0;
                PreFirstReadHostClockWaitMicroseconds = 0.0;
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
                hostClockWaitTicks = 0;
                preFirstReadHostWaitTicks = 0;
                inRunFor = false;
                segmentStartTicks = 0;
                segmentStartAheadUs = 0.0;
                segmentRecordedMidQuantum = false;
                segmentStartInstructionsValid = false;
                segmentStartInstructions = 0;
                advanceImmediatelyCached = false;
                observedCpu = null;
                startInstructionsValid = false;
                startInstructions = 0;
            }
        }

        public void Stop()
        {
            ExitRunFor();
            UnsubscribeSinksReported();
            lock(stateLock)
            {
                Enabled = false;
                machine = null;
                observedCpu = null;
            }
        }

        public void RequestEarlyStop()
        {
            System.Threading.Volatile.Write(ref earlyStopRequested, 1);
        }

        public void ForceStopRunFor()
        {
            System.Threading.Volatile.Write(ref earlyStopRequested, 1);
            try
            {
                var emu = EmulationManager.Instance != null
                    ? EmulationManager.Instance.CurrentEmulation
                    : null;
                var mts = emu != null ? emu.MasterTimeSource : null;
                if(mts != null)
                {
                    mts.Stop();
                }
            }
            catch
            {
            }
        }

        public bool RunForInterruptible(double durationSeconds)
        {
            var emu = EmulationManager.Instance != null
                ? EmulationManager.Instance.CurrentEmulation
                : null;
            var mts = emu != null ? emu.MasterTimeSource : null;
            if(emu == null || mts == null)
            {
                return false;
            }
            if(durationSeconds <= 0.0)
            {
                return true;
            }
            var targetUs = (long)Math.Round(durationSeconds * 1000000.0);
            if(targetUs <= 0L)
            {
                targetUs = 1L;
            }
            System.Threading.Volatile.Write(ref earlyStopRequested, 0);
            var targetVt = mts.ElapsedVirtualTime + TimeInterval.FromMicroseconds((ulong)targetUs);
            var doneEvent = new System.Threading.ManualResetEventSlim(false);
            int stopInitiated = 0;

            Action signalDone = () =>
            {
                try
                {
                    doneEvent.Set();
                }
                catch(ObjectDisposedException)
                {
                }
            };
            Action<TimeInterval> onSync = elapsedVt =>
            {
                if(System.Threading.Volatile.Read(ref earlyStopRequested) != 0
                    || elapsedVt >= targetVt)
                {
                    if(System.Threading.Interlocked.Exchange(ref stopInitiated, 1) == 0)
                    {
                        mts.Stop();
                        signalDone();
                    }
                }
            };
            Action onStop = () =>
            {
                signalDone();
            };
            Action<Core.IMachine, MachineStateChangedEventArgs> onMachState = (mach, args) =>
            {
                if(args != null && args.CurrentState == MachineStateChangedEventArgs.State.Aborted)
                {
                    System.Threading.Volatile.Write(ref earlyStopRequested, 1);
                    if(System.Threading.Interlocked.Exchange(ref stopInitiated, 1) == 0)
                    {
                        mts.Stop();
                        signalDone();
                    }
                }
            };

            mts.SyncHook += onSync;
            mts.StopRequested += onStop;
            emu.MachineStateChanged += onMachState;
            try
            {
                emu.ExternalsManager.Start();
                foreach(var m in emu.Machines.ToList())
                {
                    m.Start();
                }
                mts.Start();
                doneEvent.Wait();
            }
            finally
            {
                mts.SyncHook -= onSync;
                mts.StopRequested -= onStop;
                emu.MachineStateChanged -= onMachState;
                emu.PauseAll();
                doneEvent.Dispose();
            }
            return true;
        }

        private bool ReadAdvanceImmediately()
        {
            try
            {
                var owner = machine;
                var lts = owner != null ? owner.LocalTimeSource as TimeSourceBase : null;
                if(lts != null && lts.AdvanceImmediately)
                {
                    return true;
                }
                var emu = EmulationManager.Instance != null
                    ? EmulationManager.Instance.CurrentEmulation
                    : null;
                var mts = emu != null ? emu.MasterTimeSource : null;
                return mts != null && mts.AdvanceImmediately;
            }
            catch
            {
                return false;
            }
        }

        private double ReadVirtualHostAheadUs()
        {
            try
            {
                var owner = machine;
                var lts = owner != null ? owner.LocalTimeSource as TimeSourceBase : null;
                if(lts != null)
                {
                    var diffUs = lts.ElapsedVirtualHostTimeDifference.TotalMicroseconds;
                    return diffUs > 0.0 ? diffUs : 0.0;
                }
            }
            catch
            {
            }
            return 0.0;
        }

        private void SubscribeSinksReported()
        {
            UnsubscribeSinksReported();
            var owner = machine;
            if(owner == null)
            {
                return;
            }
            try
            {
                var tsb = owner.LocalTimeSource as TimeSourceBase;
                if(tsb == null)
                {
                    return;
                }
                tsb.SinksReportedHook += OnSinksReported;
                subscribedTimeSource = tsb;
            }
            catch
            {
                subscribedTimeSource = null;
            }
        }

        private void UnsubscribeSinksReported()
        {
            var tsb = subscribedTimeSource;
            subscribedTimeSource = null;
            if(tsb != null)
            {
                try
                {
                    tsb.SinksReportedHook -= OnSinksReported;
                }
                catch
                {
                }
            }
        }

        private void OnSinksReported()
        {
            var nowTicks = System.Diagnostics.Stopwatch.GetTimestamp();
            ulong curInstructions;
            var curInsnValid = TryReadExecutedInstructions(observedCpu, out curInstructions);
            var nextAheadUs = ReadVirtualHostAheadUs();
            lock(stateLock)
            {
                if(!Enabled || !inRunFor)
                {
                    return;
                }
                AccountSegmentLocked(nowTicks, curInsnValid, curInstructions);
                segmentStartTicks = nowTicks;
                segmentStartAheadUs = nextAheadUs;
                segmentStartInstructionsValid = curInsnValid;
                segmentStartInstructions = curInstructions;
                segmentRecordedMidQuantum = false;
            }
        }

        private void AccountSegmentLocked(long endTicks, bool endInsnValid, ulong endInstructions)
        {
            var elapsed = endTicks - segmentStartTicks;
            if(elapsed < 0)
            {
                elapsed = 0;
            }
            long segWait = 0;
            long segEmul = elapsed;
            if(!advanceImmediatelyCached)
            {
                var zeroInstructionsRetired =
                    !segmentRecordedMidQuantum
                    && segmentStartInstructionsValid
                    && endInsnValid
                    && endInstructions == segmentStartInstructions;
                if(zeroInstructionsRetired)
                {
                    segWait = elapsed;
                    segEmul = 0;
                }
                else if(segmentStartAheadUs > 0.0)
                {
                    var aheadTicks = (long)Math.Round(
                        (segmentStartAheadUs * System.Diagnostics.Stopwatch.Frequency) / 1000000.0
                    );
                    if(aheadTicks > 0)
                    {
                        segWait = aheadTicks < elapsed ? aheadTicks : elapsed;
                        segEmul = elapsed - segWait;
                    }
                }
            }
            hostClockWaitTicks += segWait;
            if(!Observed)
            {
                preFirstReadHostWaitTicks += segWait;
                accumulatedTicks += segEmul;
            }
            HostClockWaitMicroseconds =
                (hostClockWaitTicks * 1000000.0) / System.Diagnostics.Stopwatch.Frequency;
            PreFirstReadHostClockWaitMicroseconds =
                (preFirstReadHostWaitTicks * 1000000.0) / System.Diagnostics.Stopwatch.Frequency;
        }

        public void EnterRunFor()
        {
            bool useHostWaitHooks = false;
            lock(stateLock)
            {
                if(!Enabled || inRunFor)
                {
                    return;
                }
                inRunFor = true;
                segmentRecordedMidQuantum = false;
                advanceImmediatelyCached = advanceImmediatelyOverrideSet
                    ? advanceImmediatelyOverrideValue
                    : ReadAdvanceImmediately();
                useHostWaitHooks = !advanceImmediatelyCached;
                segmentStartAheadUs = useHostWaitHooks ? ReadVirtualHostAheadUs() : 0.0;
                segmentStartInstructionsValid = useHostWaitHooks
                    && TryReadExecutedInstructions(observedCpu, out segmentStartInstructions);
            }
            if(useHostWaitHooks)
            {
                SubscribeSinksReported();
            }
            lock(stateLock)
            {
                segmentStartTicks = System.Diagnostics.Stopwatch.GetTimestamp();
            }
        }

        public void ExitRunFor()
        {
            if(!inRunFor)
            {
                return;
            }
            var exitTicks = System.Diagnostics.Stopwatch.GetTimestamp();
            UnsubscribeSinksReported();
            ulong endInstructions = 0;
            bool endInsnValid = false;
            if(!advanceImmediatelyCached)
            {
                endInsnValid = TryReadExecutedInstructions(observedCpu, out endInstructions);
            }
            lock(stateLock)
            {
                if(!inRunFor)
                {
                    return;
                }
                if(Enabled)
                {
                    AccountSegmentLocked(exitTicks, endInsnValid, endInstructions);
                }
                inRunFor = false;
                segmentStartTicks = 0;
                segmentStartAheadUs = 0.0;
                segmentRecordedMidQuantum = false;
            }
        }

        public void CaptureStartInstructions(ICPU cpu)
        {
            observedCpu = cpu;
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
            if(HasObservedRanges && !OverlapsObservedRange(offset, Math.Max(1, width)))
            {
                return false;
            }
            var nowTicks = System.Diagnostics.Stopwatch.GetTimestamp();
            lock(stateLock)
            {
                if(!Enabled || Observed)
                {
                    return false;
                }
                long totalTicks = accumulatedTicks;
                if(inRunFor)
                {
                    var currentTicks = nowTicks - segmentStartTicks;
                    if(currentTicks > 0)
                    {
                        totalTicks += currentTicks;
                    }
                    accumulatedTicks = totalTicks;
                    segmentStartTicks = nowTicks;
                    segmentRecordedMidQuantum = true;
                }
                Observed = true;
                WallMicroseconds = (totalTicks * 1000000.0) / System.Diagnostics.Stopwatch.Frequency;
                HostClockWaitMicroseconds =
                    (hostClockWaitTicks * 1000000.0) / System.Diagnostics.Stopwatch.Frequency;
                PreFirstReadHostClockWaitMicroseconds =
                    (preFirstReadHostWaitTicks * 1000000.0) / System.Diagnostics.Stopwatch.Frequency;
            }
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

        private bool TryReadExecutedInstructions(ICPU cpu, out ulong executed)
        {
            executed = 0;
            if(cpu == null)
            {
                return false;
            }
            try
            {
                if(ReferenceEquals(cachedCpuInstance, cpu))
                {
                    if(cachedExecutedInstructionsGetter != null)
                    {
                        executed = cachedExecutedInstructionsGetter();
                        return true;
                    }
                    if(cachedExecutedInstructionsProp == null)
                    {
                        return false;
                    }
                    var cachedVal = cachedExecutedInstructionsProp.GetValue(cpu, null);
                    if(cachedVal == null)
                    {
                        return false;
                    }
                    executed = Convert.ToUInt64(cachedVal);
                    return true;
                }
                var cpuType = cpu.GetType();
                var prop = cpuType.GetProperty("ExecutedInstructions");
                Func<ulong> getter = null;
                if(prop != null && prop.PropertyType == typeof(ulong))
                {
                    var getMethod = prop.GetGetMethod();
                    if(getMethod != null)
                    {
                        try
                        {
                            getter = (Func<ulong>)Delegate.CreateDelegate(typeof(Func<ulong>), cpu, getMethod);
                        }
                        catch
                        {
                            getter = null;
                        }
                    }
                }
                cachedCpuInstance = cpu;
                cachedExecutedInstructionsProp = prop;
                cachedExecutedInstructionsGetter = getter;
                if(getter != null)
                {
                    executed = getter();
                    return true;
                }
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

        private readonly object stateLock = new object();
        private Core.IMachine machine;
        private double startVirtualUs;
        private long accumulatedTicks;
        private long hostClockWaitTicks;
        private long preFirstReadHostWaitTicks;
        private bool inRunFor;
        private long segmentStartTicks;
        private double segmentStartAheadUs;
        private bool segmentRecordedMidQuantum;
        private bool segmentStartInstructionsValid;
        private ulong segmentStartInstructions;
        private bool advanceImmediatelyCached;
        private bool advanceImmediatelyOverrideSet;
        private bool advanceImmediatelyOverrideValue;
        private int earlyStopRequested;
        [Transient]
        private ICPU observedCpu;
        [Transient]
        private TimeSourceBase subscribedTimeSource;
        [Transient]
        private ICPU cachedCpuInstance;
        [Transient]
        private Func<ulong> cachedExecutedInstructionsGetter;
        [Transient]
        private System.Reflection.PropertyInfo cachedExecutedInstructionsProp;
        private bool startInstructionsValid;
        private ulong startInstructions;
        private long[] observedRangeStarts;
        private long[] observedRangeEnds;
    }

    // Tracks the exact set of persistent-memory bytes read (and written/erased)
    // during a single boot for sound read-set outcome reuse. Uses dense bitsets
    // (1 bit per byte) so recording is O(1) with zero per-access heap allocations.
    public sealed class PersistentReadSetTracker
    {
        public const long MaxTrackedMemoryBytes = 64L * 1024L * 1024L;

        public bool Enabled { get; private set; }
        public bool Complete { get; private set; } = true;
        public string IncompleteReason { get; private set; } = string.Empty;
        public ulong TotalReads { get; private set; }
        public ulong TotalWrites { get; private set; }
        public long Size { get; private set; }
        public long ReadByteCount { get; private set; }
        public long WrittenByteCount { get; private set; }
        public long BlindWrittenByteCount { get; private set; }
        public bool HasObservedRanges => observedRangeStarts != null && observedRangeStarts.Length > 0;
        // When true (e.g. non-terminal generations capturing whole-unit ProgramTrace),
        // unwritten sibling bytes inside a partially written program unit are added
        // to the read set because ProgramTrace records the merged whole unit.
        // The overwritten bytes themselves are never marked as read.
        public bool TrackPartialUnitSiblingReads { get; set; } = true;

        public void ClearObservedRanges()
        {
            observedRangeStarts = null;
            observedRangeEnds = null;
        }

        public void SetObservedRanges(string rangesSpec)
        {
            ObservedRangeHelper.ParseSpec(rangesSpec, out observedRangeStarts, out observedRangeEnds);
        }

        public void AddObservedRange(long offset, long length)
        {
            ObservedRangeHelper.AddRange(ref observedRangeStarts, ref observedRangeEnds, offset, length);
        }

        public bool OverlapsObservedRange(long offset, long length)
        {
            return ObservedRangeHelper.Overlaps(observedRangeStarts, observedRangeEnds, offset, length);
        }

        public bool IsFullyWithinObservedRanges(long offset, long length)
        {
            return ObservedRangeHelper.Contains(observedRangeStarts, observedRangeEnds, offset, length);
        }

        public void Begin(long memorySize)
        {
            Size = memorySize;
            Enabled = true;
            Complete = true;
            IncompleteReason = string.Empty;
            TotalReads = 0;
            TotalWrites = 0;
            ReadByteCount = 0;
            WrittenByteCount = 0;
            BlindWrittenByteCount = 0;
            if(memorySize <= 0)
            {
                readBits = null;
                writtenBits = null;
                blindWriteMask = null;
                MarkIncomplete("non_positive_memory_size");
                return;
            }
            if(memorySize > MaxTrackedMemoryBytes)
            {
                readBits = null;
                writtenBits = null;
                blindWriteMask = null;
                MarkIncomplete("memory_size_exceeds_read_set_limit");
                return;
            }
            var words = (int)((memorySize + 63L) / 64L);
            if(readBits == null || readBits.Length != words)
            {
                readBits = new ulong[words];
                writtenBits = new ulong[words];
                blindWriteMask = new ulong[words];
            }
            else
            {
                Array.Clear(readBits, 0, readBits.Length);
                Array.Clear(writtenBits, 0, writtenBits.Length);
                Array.Clear(blindWriteMask, 0, blindWriteMask.Length);
            }
        }

        public void Stop()
        {
            Enabled = false;
        }

        public void Clear()
        {
            Enabled = false;
            Complete = true;
            IncompleteReason = string.Empty;
            TotalReads = 0;
            TotalWrites = 0;
            ReadByteCount = 0;
            WrittenByteCount = 0;
            BlindWrittenByteCount = 0;
            if(readBits != null)
            {
                Array.Clear(readBits, 0, readBits.Length);
            }
            if(writtenBits != null)
            {
                Array.Clear(writtenBits, 0, writtenBits.Length);
            }
            if(blindWriteMask != null)
            {
                Array.Clear(blindWriteMask, 0, blindWriteMask.Length);
            }
        }

        public void MarkIncomplete(string reason)
        {
            Complete = false;
            if(string.IsNullOrEmpty(IncompleteReason))
            {
                IncompleteReason = string.IsNullOrEmpty(reason) ? "incomplete_read_tracking" : reason;
            }
        }

        public void RecordRead(long offset, int length)
        {
            RecordRead(offset, length, true);
        }

        public void RecordUnmaskedRead(long offset, int length)
        {
            RecordRead(offset, length, false);
        }

        public void RecordRead(long offset, int length, bool maskBlindWrites)
        {
            if(!Enabled || !Complete || length <= 0 || readBits == null)
            {
                return;
            }
            long start = offset;
            long end = offset + length;
            if(start < 0)
            {
                start = 0;
            }
            if(end > Size)
            {
                end = Size;
            }
            if(start >= end)
            {
                return;
            }
            ulong[] excludeMask = maskBlindWrites ? blindWriteMask : null;
            if(!HasObservedRanges)
            {
                TotalReads++;
                ReadByteCount += MarkBitRangeMasked(readBits, excludeMask, start, end);
                return;
            }
            bool matched = false;
            for(int i = 0; i < observedRangeStarts.Length; i++)
            {
                long rStart = observedRangeStarts[i];
                long rEnd = observedRangeEnds[i];
                if(end <= rStart)
                {
                    break;
                }
                if(start >= rEnd)
                {
                    continue;
                }
                long ovStart = start > rStart ? start : rStart;
                long ovEnd = end < rEnd ? end : rEnd;
                if(ovStart < ovEnd)
                {
                    matched = true;
                    ReadByteCount += MarkBitRangeMasked(readBits, excludeMask, ovStart, ovEnd);
                }
            }
            if(matched)
            {
                TotalReads++;
            }
        }

        public void RecordWrite(long offset, int length, bool readModifyWrite = false)
        {
            if(!Enabled || !Complete || length <= 0 || writtenBits == null)
            {
                return;
            }
            long start = offset;
            long end = offset + length;
            if(start < 0)
            {
                start = 0;
            }
            if(end > Size)
            {
                end = Size;
            }
            if(start >= end)
            {
                return;
            }
            if(HasObservedRanges && !IsFullyWithinObservedRanges(start, end - start))
            {
                MarkIncomplete("write_outside_observed_persistent_ranges");
                return;
            }
            TotalWrites++;
            WrittenByteCount += MarkBitRange(writtenBits, start, end);
            if(readModifyWrite)
            {
                if(readBits != null)
                {
                    ReadByteCount += MarkBitRangeMasked(readBits, blindWriteMask, start, end);
                }
            }
            else if(blindWriteMask != null)
            {
                BlindWrittenByteCount += MarkBitRange(blindWriteMask, start, end);
            }
        }

        public void RecordErase(long offset, int length)
        {
            RecordWrite(offset, length, false);
        }

        public void MarkWriteBitRange(long offset, int length)
        {
            RecordWrite(offset, length, false);
        }

        public void MarkEraseBitRange(long offset, int length)
        {
            RecordErase(offset, length);
        }

        public void RecordPartialUnitWrite(long unitOffset, int unitSize, long writeStart, int writeLength)
        {
            if(!Enabled || !Complete || writeLength <= 0 || writtenBits == null)
            {
                return;
            }
            RecordWrite(writeStart, writeLength, false);
            if(!Complete || !TrackPartialUnitSiblingReads || unitSize <= 0)
            {
                return;
            }
            if(HasObservedRanges && !IsFullyWithinObservedRanges(unitOffset, unitSize))
            {
                MarkIncomplete("write_outside_observed_persistent_ranges");
                return;
            }
            long unitEnd = unitOffset + unitSize;
            long writeEnd = writeStart + writeLength;
            if(writeStart > unitOffset)
            {
                RecordRead(unitOffset, checked((int)(writeStart - unitOffset)));
            }
            if(writeEnd < unitEnd)
            {
                RecordRead(writeEnd, checked((int)(unitEnd - writeEnd)));
            }
        }

        public string ReadSpansToString()
        {
            if(!Complete || readBits == null || ReadByteCount == 0)
            {
                return string.Empty;
            }
            return FormatSpans(readBits, Size);
        }

        public string WriteSpansToString()
        {
            if(!Complete || writtenBits == null || WrittenByteCount == 0)
            {
                return string.Empty;
            }
            return FormatSpans(writtenBits, Size);
        }

        public string BlindWriteSpansToString()
        {
            if(!Complete || blindWriteMask == null || BlindWrittenByteCount == 0)
            {
                return string.Empty;
            }
            return FormatSpans(blindWriteMask, Size);
        }

        private static long MarkBitRange(ulong[] bits, long start, long end)
        {
            long added = 0;
            long pos = start;
            while(pos < end)
            {
                int wordIdx = (int)(pos >> 6);
                int bitOffset = (int)(pos & 63L);
                long remaining = end - pos;
                if(bitOffset == 0 && remaining >= 64L)
                {
                    ulong prev = bits[wordIdx];
                    if(prev != ulong.MaxValue)
                    {
                        bits[wordIdx] = ulong.MaxValue;
                        added += 64L - PopCount(prev);
                    }
                    pos += 64L;
                    continue;
                }
                int run = (int)Math.Min(64L - bitOffset, remaining);
                ulong mask = run == 64 ? ulong.MaxValue : (((1UL << run) - 1UL) << bitOffset);
                ulong before = bits[wordIdx];
                ulong newlySet = mask & ~before;
                if(newlySet != 0UL)
                {
                    bits[wordIdx] = before | mask;
                    added += PopCount(newlySet);
                }
                pos += run;
            }
            return added;
        }

        private static long MarkBitRangeMasked(ulong[] bits, ulong[] excludeMask, long start, long end)
        {
            if(excludeMask == null)
            {
                return MarkBitRange(bits, start, end);
            }
            long added = 0;
            long pos = start;
            while(pos < end)
            {
                int wordIdx = (int)(pos >> 6);
                int bitOffset = (int)(pos & 63L);
                long remaining = end - pos;
                int run = (int)Math.Min(64L - bitOffset, remaining);
                ulong mask = run == 64 ? ulong.MaxValue : (((1UL << run) - 1UL) << bitOffset);
                ulong allowed = mask & ~excludeMask[wordIdx];
                if(allowed != 0UL)
                {
                    ulong before = bits[wordIdx];
                    ulong newlySet = allowed & ~before;
                    if(newlySet != 0UL)
                    {
                        bits[wordIdx] = before | allowed;
                        added += PopCount(newlySet);
                    }
                }
                pos += run;
            }
            return added;
        }

        private static long PopCount(ulong value)
        {
            value = value - ((value >> 1) & 0x5555555555555555UL);
            value = (value & 0x3333333333333333UL) + ((value >> 2) & 0x3333333333333333UL);
            return (long)((((value + (value >> 4)) & 0x0F0F0F0F0F0F0F0FUL) * 0x0101010101010101UL) >> 56);
        }

        private static string FormatSpans(ulong[] bits, long memorySize)
        {
            var sb = new StringBuilder();
            long spanStart = -1;
            int numWords = bits.Length;
            for(int w = 0; w < numWords; w++)
            {
                ulong word = bits[w];
                long baseOff = (long)w << 6;
                long limit = Math.Min(memorySize - baseOff, 64L);
                if(word == 0UL)
                {
                    if(spanStart >= 0)
                    {
                        sb.Append(spanStart).Append(':').Append(baseOff - spanStart).Append('\n');
                        spanStart = -1;
                    }
                    continue;
                }
                if(limit == 64L && word == ulong.MaxValue)
                {
                    if(spanStart < 0)
                    {
                        spanStart = baseOff;
                    }
                    continue;
                }
                for(int b = 0; b < (int)limit; b++)
                {
                    if((word & (1UL << b)) != 0UL)
                    {
                        if(spanStart < 0)
                        {
                            spanStart = baseOff + b;
                        }
                    }
                    else if(spanStart >= 0)
                    {
                        sb.Append(spanStart).Append(':').Append((baseOff + b) - spanStart).Append('\n');
                        spanStart = -1;
                    }
                }
            }
            if(spanStart >= 0)
            {
                sb.Append(spanStart).Append(':').Append(memorySize - spanStart).Append('\n');
            }
            return sb.ToString();
        }

        private ulong[] readBits;
        private ulong[] writtenBits;
        private ulong[] blindWriteMask;
        private long[] observedRangeStarts;
        private long[] observedRangeEnds;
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
