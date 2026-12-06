// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.IO;

using Antmicro.Renode.Core;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Memory
{
    public sealed class WritebackPendingEntry
    {
        public uint WriteIndex { get; set; }
        public uint Offset { get; set; }
        public uint Value { get; set; }
        public uint Width { get; set; }
    }

    public sealed class WritebackFlushEvent
    {
        public uint WriteIndex { get; set; }
        public string Trigger { get; set; }
        public uint Address { get; set; }
        public uint FlushedCount { get; set; }
    }

    /// <summary>
    /// High-throughput native trace replay engine for runtime fault sweeps.
    ///
    /// Write trace binary format (12 bytes/entry, little-endian):
    ///   [uint32 write_index][uint32 flash_offset][uint32 value]
    ///
    /// Optional erase trace format (12 bytes/entry, little-endian):
    ///   [uint32 writes_at_this_point][uint32 flash_offset][uint32 erase_size]
    ///
    /// Replay semantics:
    ///   - Applies writes with write_index &lt; faultAtExclusive.
    ///   - Does not apply write_index == faultAtExclusive (fault point).
    /// </summary>
    public class TraceReplayEngine : BasicDoubleWordPeripheral, IKnownSize
    {
        public TraceReplayEngine(IMachine machine) : base(machine)
        {
            Reset();
        }

        public override void Reset()
        {
            base.Reset();
            ClearReplayEvidence();
        }

        private void ClearReplayEvidence()
        {
            LastFaultEncountered = false;
            LastFaultAddress = 0;
            LastFaultWordValue = 0;
            LastWritesApplied = 0;
            LastEntriesScanned = 0;
            LastWritebackDiscarded = 0;
            LastWritebackPending = Array.Empty<WritebackPendingEntry>();
            LastWritebackEvents = Array.Empty<WritebackFlushEvent>();
        }

        public override uint ReadDoubleWord(long offset)
        {
            return 0;
        }

        public override void WriteDoubleWord(long offset, uint value)
        {
            // No register interface; replay is monitor/API-driven.
        }

        public long Size => 0x4;

        // Target flash/NVM object (MappedMemory, NVMemory, etc.).
        public IPeripheral Target { get; set; }

        // Optional base address used for LastFaultAddress reporting.
        public uint TargetBaseAddress { get; set; }

        public bool LastFaultEncountered { get; private set; }

        public uint LastFaultAddress { get; private set; }

        public uint LastFaultWordValue { get; private set; }

        public ulong LastWritesApplied { get; private set; }

        public ulong LastEntriesScanned { get; private set; }

        public ulong LastWritebackDiscarded { get; private set; }

        public WritebackPendingEntry[] LastWritebackPending { get; private set; }

        public WritebackFlushEvent[] LastWritebackEvents { get; private set; }

        public ulong Replay(string writeTracePath, ulong faultAtExclusive)
        {
            ClearReplayEvidence();
            var writes = LoadWriteTrace(writeTracePath);
            return ReplayCore(
                writes,
                Array.Empty<EraseEntry>(),
                faultAtExclusive,
                pageSize: 0,
                eraseFill: 0xFF,
                useEraseTrace: false
            );
        }

        public ulong ReplayWithErases(
            string writeTracePath,
            string eraseTracePath,
            ulong faultAtExclusive,
            uint pageSize,
            byte eraseFill)
        {
            ClearReplayEvidence();
            if(pageSize == 0)
            {
                throw new ArgumentException("pageSize must be > 0", nameof(pageSize));
            }

            var writes = LoadWriteTrace(writeTracePath);
            var erases = LoadEraseTrace(eraseTracePath);
            return ReplayCore(
                writes,
                erases,
                faultAtExclusive,
                pageSize,
                eraseFill,
                useEraseTrace: true
            );
        }

        public ulong ReplayWriteFault(
            string writeTracePath,
            ulong faultAtExclusive,
            uint pageSize,
            byte eraseFill,
            int writeFaultMode,
            uint corruptionSeed)
        {
            ClearReplayEvidence();
            if(pageSize == 0)
            {
                throw new ArgumentException("pageSize must be > 0", nameof(pageSize));
            }

            var writes = LoadWriteTrace(writeTracePath);
            return ReplayWriteFaultCore(
                writes,
                Array.Empty<EraseEntry>(),
                faultAtExclusive,
                pageSize,
                eraseFill,
                useEraseTrace: false,
                writeFaultMode: writeFaultMode,
                corruptionSeed: corruptionSeed
            );
        }

        public ulong ReplayWriteFaultWithErases(
            string writeTracePath,
            string eraseTracePath,
            ulong faultAtExclusive,
            uint pageSize,
            byte eraseFill,
            int writeFaultMode,
            uint corruptionSeed)
        {
            ClearReplayEvidence();
            if(pageSize == 0)
            {
                throw new ArgumentException("pageSize must be > 0", nameof(pageSize));
            }

            var writes = LoadWriteTrace(writeTracePath);
            var erases = LoadEraseTrace(eraseTracePath);
            return ReplayWriteFaultCore(
                writes,
                erases,
                faultAtExclusive,
                pageSize,
                eraseFill,
                useEraseTrace: true,
                writeFaultMode: writeFaultMode,
                corruptionSeed: corruptionSeed
            );
        }

        /// <summary>
        /// Replay the durable prefix of a fixed-width write trace through a
        /// volatile FIFO write-back buffer. The write at faultAtExclusive is
        /// observed as the interrupted operation but is not buffered or
        /// applied. Pending writes are retained in LastWritebackPending for
        /// diagnostics and discarded from the durable target image.
        /// </summary>
        public ulong ReplayWriteback(
            string writeTracePath,
            string eraseTracePath,
            ulong faultAtExclusive,
            uint pageSize,
            byte eraseFill,
            ulong capacity,
            bool eraseFlushesDomain,
            uint[] barrierAddresses,
            bool recordEvents)
        {
            // Failed validation must not leave evidence from an earlier replay.
            ClearReplayEvidence();
            if(faultAtExclusive == 0)
            {
                throw new ArgumentException("faultAtExclusive must be >= 1", nameof(faultAtExclusive));
            }
            if(pageSize == 0)
            {
                throw new ArgumentException("pageSize must be > 0", nameof(pageSize));
            }
            if(capacity > int.MaxValue)
            {
                throw new ArgumentException("capacity is too large", nameof(capacity));
            }

            var writes = LoadWriteTrace(writeTracePath);
            if(writes.Length == 0)
            {
                throw new InvalidDataException("write-back replay requires a non-empty write trace");
            }
            var erases = LoadEraseTrace(eraseTracePath);
            ResolveTargetAccessors();
            ValidateWritebackInputs(writes, erases, pageSize);

            // Equal-position erases use the same deterministic tuple ordering
            // as the Python oracle: writes-at, offset, then size.
            erases = (EraseEntry[])erases.Clone();
            Array.Sort(erases, CompareEraseEntries);

            var barriers = new HashSet<uint>(barrierAddresses ?? Array.Empty<uint>());
            var pending = new Queue<WriteEntry>();
            var events = recordEvents ? new List<WritebackFlushEvent>() : null;
            var eraseIndex = 0;

            try
            {
                for(var writeIndex = 0; writeIndex < writes.Length; writeIndex++)
                {
                    var write = writes[writeIndex];
                    // Match the Python oracle: a sparse trace entry beyond the
                    // selected boundary cannot cause intervening erases to run.
                    if(write.WriteIndex > faultAtExclusive)
                    {
                        break;
                    }
                    while(eraseIndex < erases.Length && erases[eraseIndex].WritesAt < write.WriteIndex)
                    {
                        ApplyWritebackErase(
                            pending,
                            erases[eraseIndex],
                            pageSize,
                            eraseFill,
                            eraseFlushesDomain,
                            events
                        );
                        eraseIndex++;
                    }

                    if(write.WriteIndex == faultAtExclusive)
                    {
                        LastFaultEncountered = true;
                        LastFaultAddress = TargetBaseAddress + write.Offset;
                        break;
                    }

                    pending.Enqueue(write);
                    LastEntriesScanned++;
                    var address = TargetBaseAddress + write.Offset;
                    if(barriers.Contains(address))
                    {
                        FlushWritebackPending(
                            pending, events, write.WriteIndex, "address", address
                        );
                    }
                    else
                    {
                        while((ulong)pending.Count > capacity)
                        {
                            var committed = pending.Dequeue();
                            WriteWord(committed.Offset, committed.Value);
                            LastWritesApplied++;
                            RecordWritebackEvent(
                                events,
                                committed.WriteIndex,
                                "capacity",
                                TargetBaseAddress + committed.Offset,
                                1
                            );
                        }
                    }
                }

                while(eraseIndex < erases.Length && erases[eraseIndex].WritesAt < faultAtExclusive)
                {
                    ApplyWritebackErase(
                        pending,
                        erases[eraseIndex],
                        pageSize,
                        eraseFill,
                        eraseFlushesDomain,
                        events
                    );
                    eraseIndex++;
                }

                LastWritebackPending = recordEvents
                    ? PendingEvidence(pending)
                    : Array.Empty<WritebackPendingEntry>();
                LastWritebackDiscarded = (ulong)pending.Count;
                LastWritebackEvents = events == null
                    ? Array.Empty<WritebackFlushEvent>()
                    : events.ToArray();
                return LastWritesApplied;
            }
            catch
            {
                // A target write can still fail after validation. Never expose
                // partial evidence or permit the runtime to treat it as a
                // successful replay; the caller must fail closed.
                ClearReplayEvidence();
                throw;
            }
        }

        private void ValidateWritebackInputs(
            WriteEntry[] writes, EraseEntry[] erases, uint pageSize)
        {
            var knownSize = Target as IKnownSize;
            var targetSize = knownSize == null ? -1L : knownSize.Size;
            uint previousWriteIndex = 0;
            for(var index = 0; index < writes.Length; index++)
            {
                var write = writes[index];
                if(index > 0 && write.WriteIndex <= previousWriteIndex)
                {
                    throw new InvalidDataException("write trace indices must be strictly increasing");
                }
                if((write.Offset & 0x3U) != 0)
                {
                    throw new InvalidDataException("native write-back replay requires aligned four-byte writes");
                }
                if(targetSize >= 0 && (ulong)write.Offset + 4UL > (ulong)targetSize)
                {
                    throw new InvalidDataException("write trace entry is outside the replay target");
                }
                if((ulong)TargetBaseAddress + write.Offset > uint.MaxValue)
                {
                    throw new InvalidDataException("write trace address is outside uint32");
                }
                previousWriteIndex = write.WriteIndex;
            }

            uint previousWritesAt = 0;
            for(var index = 0; index < erases.Length; index++)
            {
                var erase = erases[index];
                if(index > 0 && erase.WritesAt < previousWritesAt)
                {
                    throw new InvalidDataException("erase trace writes-at positions must be monotonic");
                }
                var eraseSize = erase.EraseSize > 0 ? erase.EraseSize : pageSize;
                if(targetSize >= 0 &&
                    (ulong)erase.Offset + eraseSize > (ulong)targetSize)
                {
                    throw new InvalidDataException("erase trace entry is outside the replay target");
                }
                if((ulong)TargetBaseAddress + erase.Offset > uint.MaxValue)
                {
                    throw new InvalidDataException("erase trace address is outside uint32");
                }
                previousWritesAt = erase.WritesAt;
            }
        }

        private static int CompareEraseEntries(EraseEntry left, EraseEntry right)
        {
            var result = left.WritesAt.CompareTo(right.WritesAt);
            if(result != 0)
            {
                return result;
            }
            result = left.Offset.CompareTo(right.Offset);
            return result != 0 ? result : left.EraseSize.CompareTo(right.EraseSize);
        }

        private void ApplyWritebackErase(
            Queue<WriteEntry> pending,
            EraseEntry erase,
            uint pageSize,
            byte eraseFill,
            bool eraseFlushesDomain,
            List<WritebackFlushEvent> events)
        {
            var eraseSize = erase.EraseSize > 0 ? erase.EraseSize : pageSize;
            if(eraseFlushesDomain && pending.Count > 0)
            {
                FlushWritebackPending(
                    pending,
                    events,
                    erase.WritesAt,
                    "erase_flush",
                    TargetBaseAddress + erase.Offset
                );
            }
            else
            {
                DiscardWritebackOverlapping(pending, erase.Offset, eraseSize);
            }
            ErasePage(erase.Offset, eraseSize, eraseFill);
        }

        private void FlushWritebackPending(
            Queue<WriteEntry> pending,
            List<WritebackFlushEvent> events,
            uint writeIndex,
            string trigger,
            uint address)
        {
            var count = pending.Count;
            while(pending.Count > 0)
            {
                var write = pending.Dequeue();
                WriteWord(write.Offset, write.Value);
                LastWritesApplied++;
            }
            if(count > 0)
            {
                RecordWritebackEvent(
                    events, writeIndex, trigger, address, checked((uint)count)
                );
            }
        }

        private static void DiscardWritebackOverlapping(
            Queue<WriteEntry> pending,
            uint eraseOffset,
            uint eraseSize)
        {
            var count = pending.Count;
            var eraseStart = (ulong)eraseOffset;
            var eraseEnd = eraseStart + eraseSize;
            for(var index = 0; index < count; index++)
            {
                var write = pending.Dequeue();
                var writeStart = (ulong)write.Offset;
                var writeEnd = writeStart + 4UL;
                if(!(writeStart < eraseEnd && eraseStart < writeEnd))
                {
                    pending.Enqueue(write);
                }
            }
        }

        private static void RecordWritebackEvent(
            List<WritebackFlushEvent> events,
            uint writeIndex,
            string trigger,
            uint address,
            uint flushedCount)
        {
            if(events == null)
            {
                return;
            }
            events.Add(new WritebackFlushEvent
            {
                WriteIndex = writeIndex,
                Trigger = trigger,
                Address = address,
                FlushedCount = flushedCount,
            });
        }

        private static WritebackPendingEntry[] PendingEvidence(Queue<WriteEntry> pending)
        {
            var entries = pending.ToArray();
            var result = new WritebackPendingEntry[entries.Length];
            for(var index = 0; index < entries.Length; index++)
            {
                result[index] = new WritebackPendingEntry
                {
                    WriteIndex = entries[index].WriteIndex,
                    Offset = entries[index].Offset,
                    Value = entries[index].Value,
                    Width = 4,
                };
            }
            return result;
        }

        private ulong ReplayCore(
            WriteEntry[] writes,
            EraseEntry[] erases,
            ulong faultAtExclusive,
            uint pageSize,
            byte eraseFill,
            bool useEraseTrace)
        {
            if(faultAtExclusive == 0)
            {
                throw new ArgumentException("faultAtExclusive must be >= 1", nameof(faultAtExclusive));
            }

            ResolveTargetAccessors();

            LastFaultEncountered = false;
            LastFaultAddress = 0;
            LastFaultWordValue = 0;
            LastWritesApplied = 0;
            LastEntriesScanned = 0;

            var eraseIdx = 0;
            for(var i = 0; i < writes.Length; i++)
            {
                var w = writes[i];

                if(useEraseTrace)
                {
                    while(eraseIdx < erases.Length && erases[eraseIdx].WritesAt < w.WriteIndex)
                    {
                        var es = erases[eraseIdx].EraseSize > 0 ? erases[eraseIdx].EraseSize : pageSize;
                        ErasePage(erases[eraseIdx].Offset, es, eraseFill);
                        eraseIdx++;
                    }
                }

                if(w.WriteIndex >= faultAtExclusive)
                {
                    LastFaultEncountered = (w.WriteIndex == faultAtExclusive);
                    LastFaultAddress = LastFaultEncountered
                        ? TargetBaseAddress + w.Offset
                        : 0;
                    break;
                }

                WriteWord(w.Offset, w.Value);
                LastWritesApplied++;
                LastEntriesScanned++;
            }

            if(useEraseTrace)
            {
                while(eraseIdx < erases.Length && erases[eraseIdx].WritesAt < faultAtExclusive)
                {
                    var es = erases[eraseIdx].EraseSize > 0 ? erases[eraseIdx].EraseSize : pageSize;
                    ErasePage(erases[eraseIdx].Offset, es, eraseFill);
                    eraseIdx++;
                }
            }

            return LastWritesApplied;
        }

        private ulong ReplayWriteFaultCore(
            WriteEntry[] writes,
            EraseEntry[] erases,
            ulong faultAtExclusive,
            uint pageSize,
            byte eraseFill,
            bool useEraseTrace,
            int writeFaultMode,
            uint corruptionSeed)
        {
            if(faultAtExclusive == 0)
            {
                throw new ArgumentException("faultAtExclusive must be >= 1", nameof(faultAtExclusive));
            }
            if(writeFaultMode <= 0 || writeFaultMode == 6)
            {
                throw new ArgumentException("writeFaultMode must be one of 1,2,3,4,5", nameof(writeFaultMode));
            }

            ResolveTargetAccessors();

            LastFaultEncountered = false;
            LastFaultAddress = 0;
            LastFaultWordValue = 0;
            LastWritesApplied = 0;
            LastEntriesScanned = 0;

            ulong totalPageErases = 0;
            var eraseIdx = 0;

            for(var i = 0; i < writes.Length; i++)
            {
                var w = writes[i];

                if(useEraseTrace)
                {
                    while(eraseIdx < erases.Length && erases[eraseIdx].WritesAt < w.WriteIndex)
                    {
                        var es = erases[eraseIdx].EraseSize > 0 ? erases[eraseIdx].EraseSize : pageSize;
                        ErasePage(erases[eraseIdx].Offset, es, eraseFill);
                        eraseIdx++;
                        totalPageErases++;
                    }
                }

                if(w.WriteIndex == faultAtExclusive)
                {
                    LastFaultEncountered = true;
                    LastFaultAddress = TargetBaseAddress + w.Offset;
                    LastFaultWordValue = ApplyWriteFault(
                        w.Offset,
                        w.Value,
                        w.WriteIndex,
                        totalPageErases,
                        pageSize,
                        writeFaultMode,
                        corruptionSeed
                    );
                    LastWritesApplied++;
                    LastEntriesScanned++;
                    continue;
                }

                WriteWord(w.Offset, w.Value);
                LastWritesApplied++;
                LastEntriesScanned++;
            }

            if(useEraseTrace)
            {
                while(eraseIdx < erases.Length)
                {
                    var es = erases[eraseIdx].EraseSize > 0 ? erases[eraseIdx].EraseSize : pageSize;
                    ErasePage(erases[eraseIdx].Offset, es, eraseFill);
                    eraseIdx++;
                }
            }

            return LastWritesApplied;
        }

        private void ResolveTargetAccessors()
        {
            if(Target == null)
            {
                throw new InvalidOperationException("TraceReplayEngine.Target is not set");
            }

            targetAsDoubleWord = Target as IDoubleWordPeripheral;
            targetAsMemory = Target as IMemory;

            if(targetAsDoubleWord == null && targetAsMemory == null)
            {
                throw new InvalidOperationException(
                    "TraceReplayEngine.Target must implement IDoubleWordPeripheral or IMemory");
            }
        }

        private void WriteWord(uint offset, uint value)
        {
            if(targetAsDoubleWord != null)
            {
                targetAsDoubleWord.WriteDoubleWord(offset, value);
                return;
            }

            wordScratch[0] = (byte)(value & 0xFF);
            wordScratch[1] = (byte)((value >> 8) & 0xFF);
            wordScratch[2] = (byte)((value >> 16) & 0xFF);
            wordScratch[3] = (byte)((value >> 24) & 0xFF);
            targetAsMemory.WriteBytes(offset, wordScratch, 0, 4, this);
        }

        private uint ReadWord(uint offset)
        {
            if(targetAsDoubleWord != null)
            {
                return targetAsDoubleWord.ReadDoubleWord(offset);
            }

            var bytes = targetAsMemory.ReadBytes(offset, 4);
            return (uint)(bytes[0]
                | (bytes[1] << 8)
                | (bytes[2] << 16)
                | (bytes[3] << 24));
        }

        private uint ApplyWriteFault(
            uint offset,
            uint newWord,
            uint writeIndex,
            ulong totalPageErases,
            uint pageSize,
            int writeFaultMode,
            uint corruptionSeed)
        {
            var oldWord = ReadWord(offset);

            switch(writeFaultMode)
            {
                case 1:
                {
                    var seed = BuildFaultSeed(offset, writeIndex, totalPageErases, corruptionSeed);
                    var keepMask = NextLcg(ref seed);
                    var corrupted = KeepOneToZeroTransitions(oldWord, newWord, keepMask);
                    WriteWord(offset, corrupted);
                    return corrupted;
                }

                case 2:
                {
                    var silentValue = ((writeIndex & 1U) == 0U) ? 0xFFFFFFFFU : 0x00000000U;
                    WriteWord(offset, silentValue);
                    return silentValue;
                }

                case 3:
                {
                    WriteWord(offset, oldWord);
                    return oldWord;
                }

                case 4:
                {
                    WriteWord(offset, newWord);
                    var seed = BuildFaultSeed(offset, writeIndex, totalPageErases, corruptionSeed);
                    foreach(var neighbor in new[] { (int)offset - 4, (int)offset + 4 })
                    {
                        if(neighbor < 0)
                        {
                            continue;
                        }
                        var neighborOffset = (uint)neighbor;
                        var neighborWord = ReadWord(neighborOffset);
                        seed = NextLcg(ref seed);
                        var disturbMask = seed & 0x11111111U;
                        var disturbed = neighborWord & ~disturbMask;
                        WriteWord(neighborOffset, disturbed);
                    }
                    return newWord;
                }

                case 5:
                {
                    WriteWord(offset, newWord);
                    var effectivePageSize = Math.Max(4U, pageSize);
                    var pageStart = (offset / effectivePageSize) * effectivePageSize;
                    var wordsPerPage = Math.Max(1U, effectivePageSize / 4U);
                    var errorCount = 2 + (int)Math.Min(10UL, totalPageErases / 8UL);
                    var seed = BuildFaultSeed(offset, writeIndex, totalPageErases, corruptionSeed);
                    for(var i = 0; i < errorCount; i++)
                    {
                        seed = NextLcg(ref seed);
                        var idx = seed % wordsPerPage;
                        var targetOffset = pageStart + idx * 4U;
                        var word = ReadWord(targetOffset);
                        seed = NextLcg(ref seed);
                        var mask = seed & 0x01010101U;
                        if(mask == 0U)
                        {
                            seed = NextLcg(ref seed);
                            mask = 1U << (int)(seed % 32U);
                        }
                        var aged = word & ~mask;
                        WriteWord(targetOffset, aged);
                    }
                    return newWord;
                }

                default:
                    throw new ArgumentOutOfRangeException(nameof(writeFaultMode));
            }
        }

        private static uint KeepOneToZeroTransitions(uint oldWord, uint newWord, uint keepMask)
        {
            var bitsToFlip = oldWord & ~newWord;
            var actuallyFlipped = bitsToFlip & keepMask;
            return oldWord & ~actuallyFlipped;
        }

        private static uint NextLcg(ref uint seed)
        {
            seed = seed * 1103515245 + 12345;
            return seed;
        }

        private static uint BuildFaultSeed(uint offset, uint writeIndex, ulong totalPageErases, uint corruptionSeed)
        {
            var seed = corruptionSeed != 0 ? corruptionSeed : writeIndex;
            seed ^= offset;
            seed ^= (uint)((totalPageErases * 2654435761UL) & 0xFFFFFFFFUL);
            return seed;
        }

        private void ErasePage(uint offset, uint pageSize, byte eraseFill)
        {
            EnsureEraseScratch(pageSize, eraseFill);

            if(targetAsMemory != null)
            {
                targetAsMemory.WriteBytes(offset, eraseScratch, 0, eraseScratch.Length, this);
                return;
            }

            // Fallback for targets that expose only dword writes.
            var fillWord = (uint)(eraseFill
                | (eraseFill << 8)
                | (eraseFill << 16)
                | (eraseFill << 24));
            for(uint i = 0; i < pageSize; i += 4)
            {
                targetAsDoubleWord.WriteDoubleWord(offset + i, fillWord);
            }
        }

        private void EnsureEraseScratch(uint pageSize, byte eraseFill)
        {
            if(eraseScratch == null || eraseScratch.Length != pageSize || eraseScratchFill != eraseFill)
            {
                eraseScratch = new byte[pageSize];
                for(var i = 0; i < eraseScratch.Length; i++)
                {
                    eraseScratch[i] = eraseFill;
                }
                eraseScratchFill = eraseFill;
            }
        }

        private WriteEntry[] LoadWriteTrace(string path)
        {
            if(string.IsNullOrWhiteSpace(path))
            {
                throw new ArgumentException("Trace path is empty", nameof(path));
            }

            var fullPath = Path.GetFullPath(path);
            var mtime = File.GetLastWriteTimeUtc(fullPath);

            CachedWriteTrace cached;
            if(writeTraceCache.TryGetValue(fullPath, out cached) && cached.MtimeUtc == mtime)
            {
                return cached.Entries;
            }

            using(var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if(fs.Length % WriteEntrySizeBytes != 0)
                {
                    throw new InvalidDataException(
                        $"Write trace '{fullPath}' has invalid length {fs.Length}; expected multiple of {WriteEntrySizeBytes}");
                }

                var count = checked((int)(fs.Length / WriteEntrySizeBytes));
                var entries = new WriteEntry[count];
                using(var br = new BinaryReader(fs))
                {
                    for(var i = 0; i < count; i++)
                    {
                        entries[i] = new WriteEntry
                        {
                            WriteIndex = br.ReadUInt32(),
                            Offset = br.ReadUInt32(),
                            Value = br.ReadUInt32(),
                        };
                    }
                }

                writeTraceCache[fullPath] = new CachedWriteTrace
                {
                    MtimeUtc = mtime,
                    Entries = entries,
                };

                this.Log(LogLevel.Info, "trace_replay: loaded {0} write entries from {1}", count, fullPath);
                return entries;
            }
        }

        private EraseEntry[] LoadEraseTrace(string path)
        {
            if(string.IsNullOrWhiteSpace(path))
            {
                return Array.Empty<EraseEntry>();
            }

            var fullPath = Path.GetFullPath(path);
            var mtime = File.GetLastWriteTimeUtc(fullPath);

            CachedEraseTrace cached;
            if(eraseTraceCache.TryGetValue(fullPath, out cached) && cached.MtimeUtc == mtime)
            {
                return cached.Entries;
            }

            using(var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if(fs.Length % EraseEntrySizeBytes != 0)
                {
                    throw new InvalidDataException(
                        $"Erase trace '{fullPath}' has invalid length {fs.Length}; expected multiple of {EraseEntrySizeBytes}");
                }

                var count = checked((int)(fs.Length / EraseEntrySizeBytes));
                var entries = new EraseEntry[count];
                using(var br = new BinaryReader(fs))
                {
                    for(var i = 0; i < count; i++)
                    {
                        entries[i] = new EraseEntry
                        {
                            WritesAt = br.ReadUInt32(),
                            Offset = br.ReadUInt32(),
                            EraseSize = br.ReadUInt32(),
                        };
                    }
                }

                eraseTraceCache[fullPath] = new CachedEraseTrace
                {
                    MtimeUtc = mtime,
                    Entries = entries,
                };

                this.Log(LogLevel.Info, "trace_replay: loaded {0} erase entries from {1}", count, fullPath);
                return entries;
            }
        }

        private sealed class CachedWriteTrace
        {
            public DateTime MtimeUtc;
            public WriteEntry[] Entries;
        }

        private sealed class CachedEraseTrace
        {
            public DateTime MtimeUtc;
            public EraseEntry[] Entries;
        }

        private struct WriteEntry
        {
            public uint WriteIndex;
            public uint Offset;
            public uint Value;
        }

        private struct EraseEntry
        {
            public uint WritesAt;
            public uint Offset;
            public uint EraseSize;
        }

        private IDoubleWordPeripheral targetAsDoubleWord;
        private IMemory targetAsMemory;

        private byte[] eraseScratch;
        private byte eraseScratchFill;
        private readonly byte[] wordScratch = new byte[4];

        private readonly Dictionary<string, CachedWriteTrace> writeTraceCache =
            new Dictionary<string, CachedWriteTrace>(StringComparer.Ordinal);
        private readonly Dictionary<string, CachedEraseTrace> eraseTraceCache =
            new Dictionary<string, CachedEraseTrace>(StringComparer.Ordinal);

        private const int WriteEntrySizeBytes = 12;
        private const int EraseEntrySizeBytes = 12;
    }
}
