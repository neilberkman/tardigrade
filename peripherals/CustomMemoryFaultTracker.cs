// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Attachable fault-injection, tracing, read-observation, and read-set tracking
// helper for standalone custom memory peripherals.
//
// A consumer's custom memory model compiles cleanly outside Tardigrade with
// zero dependency on Tardigrade C# interfaces by exposing only standard System
// delegates or CLR events (ReadHook/MemoryRead, ProgramHook/WordProgrammed,
// EraseHook/BlockErased, UncorrectableReadHook) plus backing byte read/write
// accessors (RawReadBytes/RawWriteBytes or ReadBytes/WriteBytes/ReadByte/WriteByte).
// During Tardigrade audits, this sidecar attaches to TargetPeripheral and
// implements the full ITardigradeFaultInjectable, MRAM torn-word, exact fault
// evidence, call-context trace, PersistentReadObserver, PersistentReadSetTracker,
// uncorrectable-word, and tlib-safe deferred CPU halt contract.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;

using Antmicro.Migrant;
using Antmicro.Renode.Core;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Peripherals.IRQControllers;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    public sealed class CustomMemoryFaultTracker : IBytePeripheral, IWordPeripheral,
                                                   IDoubleWordPeripheral, IQuadWordPeripheral,
                                                   IKnownSize, IMemory, ITardigradeFaultInjectable
    {
        public CustomMemoryFaultTracker(IMachine machine)
        {
            this.machine = machine;
        }

        public IPeripheral TargetPeripheral
        {
            get { return targetPeripheral; }
            set { Attach(value); }
        }

        public bool IsAttached => targetPeripheral != null && hooksBound;
        public bool ReadHookActive => readHookBound;
        public bool UncorrectableReadHookActive => uncorrectableHookBound;
        public ulong ReadCpuLookupCount => readCpuLookupCount;

        public void ClearReadCpuLookupCount()
        {
            readCpuLookupCount = 0;
        }

        public IMemory Flash => this;

        public long Size
        {
            get
            {
                if(flashSizeExplicit && flashSize > 0)
                {
                    return flashSize;
                }
                if(targetPeripheral is IKnownSize knownSize && knownSize.Size > 0)
                {
                    return knownSize.Size;
                }
                if(targetSizeGetter != null)
                {
                    var s = targetSizeGetter();
                    if(s > 0)
                    {
                        return s;
                    }
                }
                return flashSize;
            }
        }

        public long FlashBaseAddress { get; set; }

        public long FlashSize
        {
            get { return Size; }
            set
            {
                flashSize = value;
                flashSizeExplicit = value > 0;
            }
        }

        public int PageSize { get; set; } = 0x1000;
        public byte EraseFill { get; set; } = 0xFF;

        public int ProgramUnitSize
        {
            get { return programUnitSize; }
            set
            {
                if(value <= 0 || (value & (value - 1)) != 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(value),
                        "ProgramUnitSize must be a positive power of two");
                }
                programUnitSize = value;
            }
        }

        public long WordSize
        {
            get { return ProgramUnitSize; }
            set { ProgramUnitSize = checked((int)value); }
        }

        public ulong ProgramAddressBase
        {
            get { return programAddressBase != 0 ? programAddressBase : (ulong)FlashBaseAddress; }
            set { programAddressBase = value; }
        }

        public ICPU CutCpu { get; set; }
        public bool HaltOnCut { get; set; } = true;
        public bool TraceWrites { get; set; }
        public bool TraceWritePc { get; set; } = true;
        public ulong DeferredHaltCount => deferredHaltCount;
        public bool DeferredHaltPending => deferredHaltPending;
        public bool LastOperationInterrupted => lastOperationInterrupted;
        public bool IsOperationInterrupted => lastOperationInterrupted || (!PassthroughMode && FaultRequiresImmediateStop);
        public bool[] LastOperationRewrittenUnits => CloneBools(lastOperationRewrittenUnits);
        public long LastOperationEffectiveOffset => lastOperationEffectiveOffset;
        public byte[] LastOperationEffectiveBytes => lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : null;
        public bool LastOperationSubUnitExpanded => lastOperationSubUnitExpanded;
        public int SubUnitOuterSyncWarnings => subUnitOuterSyncWarnings;

        public ulong TotalWordWrites { get; set; }
        public ulong FaultAtWordWrite
        {
            get { return faultAtWordWrite; }
            set
            {
                faultAtWordWrite = value;
                if(value == ulong.MaxValue)
                {
                    cutGeneration++;
                    deferredHaltPending = false;
                    ClearPendingCutHook();
                }
            }
        }
        public bool FaultFired { get; set; }
        public bool LastFaultInjected { get; set; }
        public bool FaultEverFired { get; set; }
        public bool DriverErrorFired { get; set; }
        public bool PerWriteAccurate => true;
        public bool AnyFaultFired => FaultEverFired || EraseFaultFired;
        public bool FaultRequiresImmediateStop => EraseFaultFired || (FaultEverFired && WriteFaultMode == 0);
        public uint LastFaultAddress { get; set; }
        public ulong LastFaultPC { get; set; }
        public string LastFaultCallContext { get; set; }

        public byte[] FaultFlashSnapshot
        {
            get { return CloneBytes(faultMemorySnapshot); }
            set { faultMemorySnapshot = CloneBytes(value); }
        }

        public int WriteFaultMode
        {
            get { return writeFaultMode; }
            set
            {
                if(value < 0 || value > 6)
                {
                    throw new ArgumentOutOfRangeException(nameof(value));
                }
                writeFaultMode = value;
            }
        }

        public int EraseFaultMode { get; set; }
        public uint CorruptionSeed { get; set; }
        public uint MramTornWordSeed { get; set; }

        public string MramTornWordMode
        {
            get { return mramTornWordMode; }
            set
            {
                var normalized = (value ?? "half").Trim().ToLowerInvariant();
                if(normalized != "half" && normalized != "half_retain"
                   && normalized != "untouched" && normalized != "erased"
                   && normalized != "programmed" && normalized != "uncorrectable"
                   && normalized != "corrupted")
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(value),
                        "MramTornWordMode must be half, half_retain, untouched, erased, programmed, uncorrectable, or corrupted");
                }
                mramTornWordMode = normalized;
            }
        }

        public int UncorrectableWordCount => uncorrectableWords.Count;

        // Opt-in wear by completed programs per unit; see WordWear.
        public WordWear WordWear { get; } = new WordWear();

        public void ConfigureWordWear(uint correctableAfter, uint uncorrectableAfter)
        {
            WordWear.Configure(correctableAfter, uncorrectableAfter);
            SyncReadHookBinding();
        }

        public void ClearWordWear()
        {
            WordWear.Clear();
            SyncReadHookBinding();
        }

        public bool WordWearEnabled => WordWear.Enabled;
        public ulong WordWearCorrectableReads => WordWear.CorrectableReads;
        public uint WordWearCount(long offset) => WordWear.Count(AlignDown(offset, ProgramUnitSize));
        public bool IsWordCorrectable(long offset) => WordWear.IsCorrectable(AlignDown(offset, ProgramUnitSize));
        public string WordWearToString() => WordWear.WornToString();

        public bool ThrowBusAccessException { get; set; } = true;
        public bool RaiseBusErrorOnUncorrectableRead { get; set; } = true;
        public bool LastFaultMarkedUncorrectable => lastFaultMarkedUncorrectable;
        public ulong UncorrectableReadCount => uncorrectableReadCount;
        public ulong LastUncorrectableReadWordAddress => lastUncorrectableReadWordAddress;
        public ulong LastUncorrectableReadAddress => lastUncorrectableReadAddress;
        public ulong LastUncorrectableReadPC => lastUncorrectableReadPC;

        public bool IsWordUncorrectable(long offset)
        {
            if(offset < 0 || offset >= Size)
            {
                return false;
            }
            return uncorrectableWords.Contains(AlignDown(offset, ProgramUnitSize));
        }

        public bool IsAddressUncorrectable(ulong busAddress)
        {
            long offset;
            if(!TryResolveBusAddress(busAddress, out offset))
            {
                return false;
            }
            return IsWordUncorrectable(offset);
        }

        public void MarkWordUncorrectable(long offset)
        {
            if(offset < 0 || offset >= Size)
            {
                return;
            }
            MarkWordUncorrectableInternal(AlignDown(offset, ProgramUnitSize));
        }

        public void ClearUncorrectableWord(long offset)
        {
            if(offset < 0 || offset >= Size)
            {
                return;
            }
            if(uncorrectableWords.Remove(AlignDown(offset, ProgramUnitSize)))
            {
                SyncUncorrectableHookBinding();
                SyncReadHookBinding();
            }
        }

        public void ClearUncorrectableWords()
        {
            var hadAny = uncorrectableWords.Count > 0;
            uncorrectableWords.Clear();
            ClearUncorrectableReadLog();
            if(hadAny)
            {
                SyncUncorrectableHookBinding();
                SyncReadHookBinding();
            }
        }

        public string UncorrectableWordsToString()
        {
            return FormatWordOffsets(uncorrectableWords);
        }

        public string FaultUncorrectableWordsToString()
        {
            return FormatWordOffsets(faultUncorrectableWords);
        }

        public string UncorrectableReadsToString()
        {
            if(uncorrectableReads.Count == 0)
            {
                return string.Empty;
            }
            var result = new StringBuilder(uncorrectableReads.Count * 64);
            foreach(var entry in uncorrectableReads)
            {
                result.Append(entry.Index);
                result.Append(':');
                result.Append(entry.WordOffset);
                result.Append(":0x");
                result.Append(entry.WordBusAddress.ToString("X8"));
                result.Append(":0x");
                result.Append(entry.AccessBusAddress.ToString("X8"));
                result.Append(':');
                result.Append(entry.Width);
                result.Append(":0x");
                result.Append(entry.PC.ToString("X8"));
                result.Append('\n');
            }
            return result.ToString();
        }

        public void ClearUncorrectableReadLog()
        {
            uncorrectableReads.Clear();
            uncorrectableReadCount = 0;
            lastUncorrectableReadWordAddress = 0;
            lastUncorrectableReadAddress = 0;
            lastUncorrectableReadPC = 0;
        }

        public bool PreserveCountersAcrossReset { get; set; }
        public int DiffLookahead { get; set; } = 32;
        public bool SkipShadowScan { get; set; } = true;
        public bool PassthroughMode { get; set; }

        public FlashWear Wear { get; } = new FlashWear();
        public ulong TotalPageErases { get; set; }
        public ulong FaultAtPageErase
        {
            get { return faultAtPageErase; }
            set
            {
                faultAtPageErase = value;
                if(value == ulong.MaxValue)
                {
                    cutGeneration++;
                    deferredHaltPending = false;
                    ClearPendingCutHook();
                }
            }
        }
        public bool EraseFaultFired { get; set; }
        public bool EraseTraceEnabled { get; set; }
        public int EraseTraceCount => eraseTrace.Count;

        public string EraseTraceToString()
        {
            if(eraseTrace.Count == 0)
            {
                return string.Empty;
            }
            var result = new StringBuilder(eraseTrace.Count * 40);
            foreach(var entry in eraseTrace)
            {
                result.Append(entry.Index);
                result.Append(':');
                result.Append(entry.Offset);
                result.Append(':');
                result.Append(entry.WritesAt);
                result.Append(':');
                result.Append(entry.EraseSize);
                if(entry.PC != 0)
                {
                    result.Append(":0x");
                    result.Append(entry.PC.ToString("X8"));
                }
                result.Append('\n');
            }
            return result.ToString();
        }

        public void EraseTraceClear()
        {
            eraseTrace.Clear();
            eraseCallContexts.Clear();
        }

        public bool WriteTraceEnabled { get; set; }
        public bool WriteTraceWidthExplicit => true;
        public int WriteTraceCount => writeTrace.Count;

        public string WriteTraceToString()
        {
            var result = new StringBuilder(writeTrace.Count * 48);
            foreach(var entry in writeTrace)
            {
                result.Append(entry.Index);
                result.Append(':');
                result.Append(entry.Offset);
                result.Append(':');
                result.Append(entry.Value);
                result.Append(':');
                result.Append(entry.Width);
                if(entry.PC != 0)
                {
                    result.Append(":0x");
                    result.Append(entry.PC.ToString("X8"));
                }
                result.Append('\n');
            }
            return result.ToString();
        }

        public void WriteTraceClear()
        {
            writeTrace.Clear();
        }

        public string WriteCallContextToString()
        {
            if(writeCallContexts.Count == 0)
            {
                return string.Empty;
            }
            var sb = new StringBuilder(writeCallContexts.Count * 128);
            foreach(var kv in writeCallContexts.OrderBy(k => k.Key))
            {
                if(!string.IsNullOrEmpty(kv.Value))
                {
                    sb.Append(kv.Key).Append(':').Append(kv.Value).Append('\n');
                }
            }
            return sb.ToString();
        }

        public string EraseCallContextToString()
        {
            if(eraseCallContexts.Count == 0)
            {
                return string.Empty;
            }
            var sb = new StringBuilder(eraseCallContexts.Count * 128);
            foreach(var kv in eraseCallContexts.OrderBy(k => k.Key))
            {
                if(!string.IsNullOrEmpty(kv.Value))
                {
                    sb.Append(kv.Key).Append(':').Append(kv.Value).Append('\n');
                }
            }
            return sb.ToString();
        }

        public RecoveryTraceTimes TraceTimes { get; } = new RecoveryTraceTimes();

        public int ProgramTraceCount => programTrace.Count;

        public IEnumerable<ProgramTraceRecord> DrainProgramTraceContexts()
        {
            foreach(var entry in programTrace)
            {
                string context;
                writeCallContexts.TryGetValue(entry.Index, out context);
                writeCallContexts.Remove(entry.Index);
                yield return new ProgramTraceRecord(
                    entry.Index, entry.Offset, entry.Width,
                    entry.Intended, entry.PreProgram, entry.PostProgram,
                    entry.Faulted, entry.PC, context
                );
            }
        }

        public string ProgramTraceToString()
        {
            var result = new StringBuilder(programTrace.Count * 140);
            foreach(var entry in programTrace)
            {
                result.Append(entry.Index);
                result.Append(':');
                result.Append(entry.Offset);
                result.Append(':');
                result.Append(entry.Width);
                result.Append(':');
                AppendHex(result, entry.Intended);
                result.Append(':');
                AppendHex(result, entry.PreProgram);
                result.Append(':');
                AppendHex(result, entry.PostProgram);
                result.Append(':');
                result.Append(entry.Faulted ? '1' : '0');
                if(entry.PC != 0)
                {
                    result.Append(":0x");
                    result.Append(entry.PC.ToString("X8"));
                }
                result.Append('\n');
            }
            return result.ToString();
        }

        public void ProgramTraceClear()
        {
            programTrace.Clear();
            writeCallContexts.Clear();
            ClearFaultEvidence();
        }

        public bool TrackingBaseSnapshotAvailable =>
            trackingBaseSnapshot != null && trackingBaseSnapshot.Length == Size;
        public byte[] TrackingBaseSnapshot => CloneBytes(trackingBaseSnapshot);
        public int TrackingBaseSnapshotSize =>
            trackingBaseSnapshot != null ? trackingBaseSnapshot.Length : 0;

        public string TrackingBaseUncorrectableWordsToString()
        {
            return FormatWordOffsets(trackingBaseUncorrectableWords);
        }

        public void TrackingBaseSnapshotClear()
        {
            trackingBaseSnapshot = null;
            trackingBaseUncorrectableWords.Clear();
        }

        public ulong LastFaultWriteIndex => lastFaultWriteIndex;
        public ulong LastFaultEraseIndex => lastFaultEraseIndex;
        public ulong LastFaultProgramAddress => lastFaultProgramAddress;
        public long LastFaultOffset => lastFaultOffset;
        public int LastFaultProgramWidth => lastFaultProgramWidth;
        public int LastFaultEraseSize => lastFaultProgramWidth;
        public byte[] LastFaultIntendedBytes => CloneBytes(lastFaultIntendedBytes);
        public byte[] LastFaultPreProgramBytes => CloneBytes(lastFaultPreProgramBytes);
        public byte[] LastFaultPreEraseBytes => CloneBytes(lastFaultPreProgramBytes);
        public byte[] LastFaultPostFaultBytes => CloneBytes(lastFaultPostFaultBytes);
        public byte[] LastFaultPostEraseBytes => CloneBytes(lastFaultPostFaultBytes);
        public byte[] FaultMemorySnapshot => CloneBytes(faultMemorySnapshot);
        public int FaultMemorySnapshotSize => faultMemorySnapshot != null ? faultMemorySnapshot.Length : 0;
        public bool FaultEvidenceExact =>
            ((lastFaultWriteIndex != 0 && lastFaultProgramWidth == ProgramUnitSize)
             || (lastFaultEraseIndex != 0 && lastFaultProgramWidth > 0))
            && lastFaultOffset >= 0
            && lastFaultIntendedBytes != null
            && lastFaultIntendedBytes.Length == lastFaultProgramWidth
            && lastFaultPreProgramBytes != null
            && lastFaultPreProgramBytes.Length == lastFaultProgramWidth
            && lastFaultPostFaultBytes != null
            && lastFaultPostFaultBytes.Length == lastFaultProgramWidth
            && faultMemorySnapshot != null
            && faultMemorySnapshot.Length == Size;
        public bool EraseFaultEvidenceExact =>
            lastFaultEraseIndex != 0 && FaultEvidenceExact;

        public ulong TrackingStartAddress
        {
            get { return trackingStartAddress; }
            set
            {
                RemoveStartHook();
                configuredTrackingStartAddress = value;
                trackingStartAddress = value;
                trackingStarted = value == 0;
                if(!trackingStarted)
                {
                    TrackingBaseSnapshotClear();
                    ResetCampaignObservability();
                }
                UpdateTrackingBoundaryHooks();
            }
        }
        public bool TrackingStarted => trackingStarted;
        public bool NativeTrackingStartReliable => true;
        public bool StartHookInstalled => startHookInstalled;

        public ulong TrackingStopAddress
        {
            get { return trackingStopAddress; }
            set
            {
                RemoveStopHook();
                trackingStopAddress = value;
                trackingStopHit = false;
                trackingStopWrites = 0;
                trackingStopErases = 0;
                UpdateTrackingBoundaryHooks();
            }
        }
        public bool TrackingStopHit => trackingStopHit;
        public ulong TrackingStopWrites => trackingStopWrites;
        public ulong TrackingStopErases => trackingStopErases;
        public bool StopHookInstalled => stopHookInstalled;

        public bool ReadFaultEnabled { get; set; }
        public long ReadFaultAddress { get; set; } = -1;
        public uint ReadFaultSeed { get; set; }
        public int ReadFaultBitFlips { get; set; } = 1;
        public bool ReadFaultFired { get; set; }
        public ulong ReadFaultSkipCount { get; set; }
        public ulong ReadFaultTotalReads { get; set; }

        public PersistentReadObserver ReadObserver => readObserver;
        private readonly PersistentReadObserver readObserver = new PersistentReadObserver();
        public PersistentReadSetTracker ReadSetTracker => readSetTracker;
        private readonly PersistentReadSetTracker readSetTracker = new PersistentReadSetTracker();

        public void SetObservedPersistentRanges(string rangesSpec)
        {
            observedRangesSpec = rangesSpec;
            readObserver.SetObservedRanges(rangesSpec);
            readSetTracker.SetObservedRanges(rangesSpec);
            EnsureBackingDelegates();
            observedRangesMirror?.Invoke(rangesSpec);
        }

        public void ClearObservedPersistentRanges()
        {
            observedRangesSpec = null;
            readObserver.ClearObservedRanges();
            readSetTracker.ClearObservedRanges();
            EnsureBackingDelegates();
            observedRangesMirror?.Invoke(null);
        }

        public void BeginReadSetTracking(ICPU cpu = null)
        {
            EnsureBackingDelegates();
            readSetTracker.Begin(Size);
            SyncReadHookBinding();
        }

        public void StopReadSetTracking(ICPU cpu = null)
        {
            readSetTracker.Stop();
            SyncReadHookBinding();
        }

        public void BeginFirstReadObservation(ICPU cpu = null)
        {
            EnsureBackingDelegates();
            readObserver.Begin(machine);
            readObserver.CaptureStartInstructions(cpu);
            if(cpu != null)
            {
                ulong pc = 0;
                try
                {
                    pc = cpu.PC.RawValue;
                }
                catch
                {
                    pc = 0;
                }
                long xipOffset;
                if(TryResolveAddress((long)pc, out xipOffset))
                {
                    readObserver.Record(
                        xipOffset,
                        ProgramAddressBase + (ulong)xipOffset,
                        2,
                        pc,
                        "insn_fetch",
                        cpu);
                }
            }
            SyncReadHookBinding();
        }

        public void StopFirstReadObservation()
        {
            readObserver.Stop();
            SyncReadHookBinding();
        }

        public void InvalidateShadow()
        {
            // Direct hook interception needs no shadow scan.
        }

        // Attach to a standalone custom memory peripheral via standard CLR
        // delegates/events and backing byte read/write accessors.
        public void Attach(IPeripheral target)
        {
            if(ReferenceEquals(targetPeripheral, target) && hooksBound)
            {
                EnsureBackingDelegates();
                return;
            }
            Detach();
            targetPeripheral = target;
            if(target == null)
            {
                return;
            }
            BindBackingDelegates(target);
            BindTargetHooks(target);
            hooksBound = true;
            SyncReadHookBinding(force: true);
            SyncUncorrectableHookBinding(force: true);
            if(observedRangesSpec != null)
            {
                observedRangesMirror?.Invoke(observedRangesSpec);
            }
        }

        public void Detach()
        {
            ClearPendingCutHook();
            if(targetPeripheral != null)
            {
                UnbindTargetHooks(targetPeripheral);
            }
            targetPeripheral = null;
            hooksBound = false;
            readHookBound = false;
            uncorrectableHookBound = false;
            ClearBackingDelegates();
        }

        public void RestoreSnapshotRaw(byte[] data)
        {
            if(data == null)
            {
                return;
            }
            cutGeneration++;
            deferredHaltPending = false;
            ClearPendingCutHook();
            lastOperationInterrupted = false;
            lastOperationRewrittenUnits = new bool[0];
            lastOperationEffectiveOffset = 0;
            lastOperationEffectiveBytes = null;
            lastOperationSubUnitExpanded = false;
            subUnitOuterSyncWarnings = 0;
            var count = checked((int)Math.Min((long)data.Length, Size));
            WriteBackingRaw(0, data, 0, count);
            ClearUncorrectableWords();
        }

        // Direct IMemory / IBytePeripheral / IDoubleWordPeripheral host access
        // forwards to the attached target's raw backing store without triggering
        // campaign fault injection or read-set tracking.
        public byte ReadByte(long offset)
        {
            var data = ReadBytes(offset, 1);
            return data.Length > 0 ? data[0] : (byte)0;
        }

        public ushort ReadWord(long offset)
        {
            var data = ReadBytes(offset, 2);
            if(data.Length < 2)
            {
                return 0;
            }
            return (ushort)(data[0] | (data[1] << 8));
        }

        public uint ReadDoubleWord(long offset)
        {
            var data = ReadBytes(offset, 4);
            if(data.Length < 4)
            {
                return 0;
            }
            return (uint)(data[0]
                | (data[1] << 8)
                | (data[2] << 16)
                | (data[3] << 24));
        }

        public ulong ReadQuadWord(long offset)
        {
            var data = ReadBytes(offset, 8);
            ulong result = 0;
            for(var i = 0; i < data.Length; i++)
            {
                result |= (ulong)data[i] << (8 * i);
            }
            return result;
        }

        public byte[] ReadBytes(long offset, int count)
        {
            return ReadBytes(offset, count, null);
        }

        public byte[] ReadBytes(long offset, int count, IPeripheral context)
        {
            if(!ValidRange(offset, count))
            {
                return new byte[0];
            }
            return ReadBackingRaw(offset, count);
        }

        public void WriteByte(long offset, byte value)
        {
            WriteBytes(offset, new[] { value }, 0, 1);
        }

        public void WriteWord(long offset, ushort value)
        {
            WriteBytes(offset, new[]
            {
                (byte)(value & 0xFF),
                (byte)((value >> 8) & 0xFF),
            }, 0, 2);
        }

        public void WriteDoubleWord(long offset, uint value)
        {
            WriteBytes(offset, new[]
            {
                (byte)(value & 0xFF),
                (byte)((value >> 8) & 0xFF),
                (byte)((value >> 16) & 0xFF),
                (byte)((value >> 24) & 0xFF),
            }, 0, 4);
        }

        public void WriteQuadWord(long offset, ulong value)
        {
            var bytes = new byte[8];
            for(var i = 0; i < 8; i++)
            {
                bytes[i] = (byte)((value >> (8 * i)) & 0xFF);
            }
            WriteBytes(offset, bytes, 0, 8);
        }

        public void WriteBytes(long offset, byte[] array)
        {
            if(array == null)
            {
                return;
            }
            WriteBytes(offset, array, 0, array.Length, null);
        }

        public void WriteBytes(long offset, byte[] array, int startingIndex, int count)
        {
            WriteBytes(offset, array, startingIndex, count, null);
        }

        public void WriteBytes(long offset, byte[] array, int startingIndex, int count,
                               IPeripheral context)
        {
            if(array == null || startingIndex < 0 || count < 0
               || startingIndex > array.Length - count || !ValidRange(offset, count))
            {
                return;
            }
            WriteBackingRaw(offset, array, startingIndex, count);
            ClearUncorrectableRange(offset, count);
        }

        public void Reset()
        {
            RemoveStartHook();
            RemoveStopHook();
            ClearPendingCutHook();
            cutGeneration++;
            deferredHaltPending = false;
            lastOperationInterrupted = false;
            lastOperationRewrittenUnits = new bool[0];
            lastOperationEffectiveOffset = 0;
            lastOperationEffectiveBytes = null;
            lastOperationSubUnitExpanded = false;
            subUnitOuterSyncWarnings = 0;
            cachedSystemBus = null;
            EnsureBackingDelegates();
            SyncReadHookBinding();
            SyncUncorrectableHookBinding();

            if(trackingStopHit || FaultEverFired || EraseFaultFired)
            {
                trackingStartAddress = 0;
                trackingStarted = false;
            }
            else if(PreserveCountersAcrossReset)
            {
                if(trackingStarted)
                {
                    trackingStartAddress = 0;
                }
                else
                {
                    trackingStartAddress = configuredTrackingStartAddress;
                }
            }
            else
            {
                trackingStartAddress = configuredTrackingStartAddress;
                trackingStarted = trackingStartAddress == 0;
                ResetCampaignObservability();
            }
            UpdateTrackingBoundaryHooks();
        }

        // Public entry points so custom models or test scripts can also invoke
        // hooks directly if desired without reflection.
        public void NotifyRead(long offset, int width, bool unmasked = false)
        {
            OnTargetRead(offset, width, unmasked);
        }

        public bool CheckUncorrectableRead(long offset, int width)
        {
            return OnTargetUncorrectableRead(offset, width);
        }

        public bool CheckAndRecordUncorrectableRead(long offset, int width)
        {
            return OnTargetQueryUncorrectableRead(offset, width);
        }

        public byte[] InterceptProgram(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            return OnTargetProgram(offset, preBytes, intendedBytes);
        }

        public bool TryInterceptProgram(long offset, byte[] preBytes, byte[] intendedBytes,
                                        out byte[] effectiveBytes, out bool completed)
        {
            effectiveBytes = OnTargetProgram(offset, preBytes, intendedBytes);
            completed = effectiveBytes != null && !lastOperationInterrupted;
            return completed;
        }

        public bool TryInterceptProgram(long offset, byte[] preBytes, byte[] intendedBytes,
                                        out byte[] effectiveBytes, out bool completed,
                                        out bool[] rewrittenUnits)
        {
            effectiveBytes = OnTargetProgram(offset, preBytes, intendedBytes);
            completed = effectiveBytes != null && !lastOperationInterrupted;
            rewrittenUnits = CloneBools(lastOperationRewrittenUnits);
            return completed;
        }

        public bool TryInterceptProgramSpan(long offset, byte[] preBytes, byte[] intendedBytes,
                                            out long effectiveOffset, out byte[] effectiveBytes,
                                            out bool completed, out bool[] rewrittenUnits)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                effectiveOffset = offset;
                effectiveBytes = null;
                completed = false;
            }
            else
            {
                effectiveOffset = lastOperationEffectiveOffset;
                effectiveBytes = lastOperationEffectiveBytes != null
                    ? CloneBytes(lastOperationEffectiveBytes)
                    : slice;
                completed = !lastOperationInterrupted;
            }
            rewrittenUnits = CloneBools(lastOperationRewrittenUnits);
            return completed;
        }

        public byte[] InterceptErase(long offset, int length, byte[] preEraseBytes)
        {
            return OnTargetErase(offset, length, preEraseBytes);
        }

        public bool TryInterceptErase(long offset, int length, byte[] preEraseBytes,
                                      out byte[] effectiveBytes, out bool completed)
        {
            effectiveBytes = OnTargetErase(offset, length, preEraseBytes);
            completed = effectiveBytes != null && !lastOperationInterrupted;
            return completed;
        }

        public bool TryInterceptErase(long offset, int length, byte[] preEraseBytes,
                                      out byte[] effectiveBytes, out bool completed,
                                      out bool[] rewrittenUnits)
        {
            effectiveBytes = OnTargetErase(offset, length, preEraseBytes);
            completed = effectiveBytes != null && !lastOperationInterrupted;
            rewrittenUnits = CloneBools(lastOperationRewrittenUnits);
            return completed;
        }

        // -------------------------------------------------------------------
        // Hook callbacks invoked by the attached standalone custom peripheral
        // -------------------------------------------------------------------

        private void OnTargetRead2(long offset, int width)
        {
            OnTargetRead(offset, width, false);
        }

        private void OnTargetRead(long offset, int width, bool unmasked)
        {
            if(inHostBackingAccess || width <= 0 || offset < 0 || offset >= Size)
            {
                return;
            }
            var needReadSet = readSetTracker.Enabled
                && readSetTracker.Complete
                && (!readSetTracker.HasObservedRanges
                    || readSetTracker.OverlapsObservedRange(offset, width));
            var needReadObserver = readObserver.Enabled
                && !readObserver.Observed
                && (!readObserver.HasObservedRanges
                    || readObserver.OverlapsObservedRange(offset, width));
            var needUncorrectable = !targetHandlesUncorrectableExplicitly
                && uncorrectableWords.Count > 0
                && (PassthroughMode || !FaultRequiresImmediateStop)
                && HasUncorrectableWordInSpan(offset, width);
            // After an interrupted operation the device is in its cut state
            // until tooling clears the fault: reads do not count.
            var needWear = WordWear.CorrectableUnits > 0 && !AnyFaultFired;
            if(!needReadSet && !needReadObserver && !needUncorrectable)
            {
                if(needWear)
                {
                    ICPU wearCpu;
                    ulong wearPc;
                    if(TryGetActiveCpu(out wearCpu, out wearPc, readPc: false))
                    {
                        WordWear.NoteCpuRead(offset, width, ProgramUnitSize, uncorrectableWords.Contains);
                    }
                    return;
                }
                if(!HasActiveReadConsumer())
                {
                    SyncReadHookBinding();
                }
                return;
            }
            ICPU cpu;
            ulong pc;
            readCpuLookupCount++;
            if(!TryGetActiveCpu(out cpu, out pc, readPc: needReadObserver || needUncorrectable))
            {
                // Ignore tooling/monitor/probe reads outside CPU execution.
                return;
            }
            if(needWear)
            {
                WordWear.NoteCpuRead(offset, width, ProgramUnitSize, uncorrectableWords.Contains);
            }
            if(needReadSet)
            {
                readSetTracker.RecordRead(offset, width, !unmasked);
            }
            if(needReadObserver)
            {
                readObserver.Record(
                    offset,
                    ProgramAddressBase + (ulong)offset,
                    width,
                    pc,
                    "read",
                    cpu);
                if(readObserver.Observed && !HasActiveReadConsumer())
                {
                    SyncReadHookBinding();
                }
            }
            if(needUncorrectable)
            {
                CheckAndRaiseUncorrectableRead(offset, width, cpu, pc);
            }
        }

        private bool OnTargetUncorrectableRead1(long offset)
        {
            return OnTargetUncorrectableRead(offset, ProgramUnitSize);
        }

        private bool OnTargetUncorrectableRead(long offset, int width)
        {
            return CheckUncorrectableReadInternal(
                offset, width, raiseBusError: RaiseBusErrorOnUncorrectableRead);
        }

        private bool OnTargetQueryUncorrectableRead1(long offset)
        {
            return OnTargetQueryUncorrectableRead(offset, ProgramUnitSize);
        }

        private bool OnTargetQueryUncorrectableRead(long offset, int width)
        {
            return CheckUncorrectableReadInternal(
                offset, width, raiseBusError: false);
        }

        private bool CheckUncorrectableReadInternal(long offset, int width, bool raiseBusError)
        {
            if(inHostBackingAccess
               || uncorrectableWords.Count == 0
               || (!PassthroughMode && FaultRequiresImmediateStop)
               || width <= 0 || offset < 0 || offset >= Size
               || !HasUncorrectableWordInSpan(offset, width))
            {
                return false;
            }
            ICPU cpu;
            ulong pc;
            if(!TryGetActiveCpu(out cpu, out pc))
            {
                return false;
            }
            return CheckAndRaiseUncorrectableRead(offset, width, cpu, pc, raiseBusError);
        }

        private bool HasUncorrectableWordInSpan(long offset, int width)
        {
            if(uncorrectableWords.Count == 0 || width <= 0)
            {
                return false;
            }
            var clampedEnd = Math.Min(Size, offset + width);
            if(clampedEnd <= offset)
            {
                return false;
            }
            var firstUnit = AlignDown(offset, ProgramUnitSize);
            var lastUnit = AlignDown(clampedEnd - 1, ProgramUnitSize);
            for(var unit = firstUnit; unit <= lastUnit; unit += ProgramUnitSize)
            {
                if(uncorrectableWords.Contains(unit))
                {
                    return true;
                }
            }
            return false;
        }

        private bool HasActiveReadConsumer()
        {
            return (readSetTracker.Enabled && readSetTracker.Complete)
                || (readObserver.Enabled && !readObserver.Observed)
                || (!targetHandlesUncorrectableExplicitly && uncorrectableWords.Count > 0)
                || WordWear.CorrectableUnits > 0;
        }

        private void SyncReadHookBinding(bool force = false)
        {
            if(targetPeripheral == null || !hooksBound)
            {
                return;
            }
            EnsureBackingDelegates();
            var shouldBind = HasActiveReadConsumer();
            if(!force && shouldBind == readHookBound)
            {
                return;
            }
            readHookToggler?.Invoke(shouldBind);
            readHookBound = shouldBind && readHookToggler != null;
        }

        private void SyncUncorrectableHookBinding(bool force = false)
        {
            if(targetPeripheral == null || !hooksBound)
            {
                return;
            }
            EnsureBackingDelegates();
            var shouldBind = targetHandlesUncorrectableExplicitly && uncorrectableWords.Count > 0;
            if(!force && shouldBind == uncorrectableHookBound)
            {
                return;
            }
            uncorrectableHookToggler?.Invoke(shouldBind);
            uncorrectableHookBound = shouldBind && uncorrectableHookToggler != null;
        }

        private bool CheckAndRaiseUncorrectableRead(long offset, int width, ICPU cpu, ulong pc,
                                                   bool raiseBusError = true)
        {
            var clampedEnd = Math.Min(Size, offset + width);
            if(clampedEnd <= offset)
            {
                return false;
            }
            var firstUnit = AlignDown(offset, ProgramUnitSize);
            var lastUnit = AlignDown(clampedEnd - 1, ProgramUnitSize);
            for(var unit = firstUnit; unit <= lastUnit; unit += ProgramUnitSize)
            {
                if(uncorrectableWords.Contains(unit))
                {
                    RecordUncorrectableRead(unit, offset, width, pc);
                    if(raiseBusError && RaiseBusErrorOnUncorrectableRead)
                    {
                        RaiseBusError(cpu);
                    }
                    return true;
                }
            }
            return false;
        }

        private bool OnQueryOperationInterrupted()
        {
            return lastOperationInterrupted || (!PassthroughMode && FaultRequiresImmediateStop);
        }

        private ValueTuple<long, byte[]> OnTargetProgramWithOffset(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                return ValueTuple.Create(offset, (byte[])null);
            }
            return ValueTuple.Create(
                lastOperationEffectiveOffset,
                lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : slice);
        }

        private Tuple<long, byte[]> OnTargetProgramWithOffsetTuple(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                return Tuple.Create(offset, (byte[])null);
            }
            return Tuple.Create(
                lastOperationEffectiveOffset,
                lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : slice);
        }

        private ValueTuple<long, byte[], bool> OnTargetProgramWithOffsetAndStatus(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                return ValueTuple.Create(offset, (byte[])null, false);
            }
            return ValueTuple.Create(
                lastOperationEffectiveOffset,
                lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : slice,
                !lastOperationInterrupted);
        }

        private Tuple<long, byte[], bool> OnTargetProgramWithOffsetAndStatusTuple(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                return Tuple.Create(offset, (byte[])null, false);
            }
            return Tuple.Create(
                lastOperationEffectiveOffset,
                lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : slice,
                !lastOperationInterrupted);
        }

        private ValueTuple<long, byte[], bool, bool[]> OnTargetProgramWithOffsetAndUnitStatus(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                return ValueTuple.Create(offset, (byte[])null, false, CloneBools(lastOperationRewrittenUnits));
            }
            return ValueTuple.Create(
                lastOperationEffectiveOffset,
                lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : slice,
                !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private Tuple<long, byte[], bool, bool[]> OnTargetProgramWithOffsetAndUnitStatusTuple(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var slice = OnTargetProgramCore(offset, preBytes, intendedBytes, false);
            if(slice == null)
            {
                return Tuple.Create(offset, (byte[])null, false, CloneBools(lastOperationRewrittenUnits));
            }
            return Tuple.Create(
                lastOperationEffectiveOffset,
                lastOperationEffectiveBytes != null ? CloneBytes(lastOperationEffectiveBytes) : slice,
                !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private ValueTuple<byte[], bool> OnTargetProgramWithStatus(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgram(offset, preBytes, intendedBytes);
            return ValueTuple.Create(effective, effective != null && !lastOperationInterrupted);
        }

        private Tuple<byte[], bool> OnTargetProgramWithStatusTuple(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgram(offset, preBytes, intendedBytes);
            return Tuple.Create(effective, effective != null && !lastOperationInterrupted);
        }

        private ValueTuple<byte[], bool, bool[]> OnTargetProgramWithUnitStatus(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgram(offset, preBytes, intendedBytes);
            return ValueTuple.Create(
                effective,
                effective != null && !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private Tuple<byte[], bool, bool[]> OnTargetProgramWithUnitStatusTuple(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgram(offset, preBytes, intendedBytes);
            return Tuple.Create(
                effective,
                effective != null && !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private ValueTuple<byte[], bool> OnTargetProgramSpanWithStatus(long offset, int width, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgramSpan(offset, width, preBytes, intendedBytes);
            return ValueTuple.Create(effective, effective != null && !lastOperationInterrupted);
        }

        private Tuple<byte[], bool> OnTargetProgramSpanWithStatusTuple(long offset, int width, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgramSpan(offset, width, preBytes, intendedBytes);
            return Tuple.Create(effective, effective != null && !lastOperationInterrupted);
        }

        private ValueTuple<byte[], bool, bool[]> OnTargetProgramSpanWithUnitStatus(long offset, int width, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgramSpan(offset, width, preBytes, intendedBytes);
            return ValueTuple.Create(
                effective,
                effective != null && !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private Tuple<byte[], bool, bool[]> OnTargetProgramSpanWithUnitStatusTuple(long offset, int width, byte[] preBytes, byte[] intendedBytes)
        {
            var effective = OnTargetProgramSpan(offset, width, preBytes, intendedBytes);
            return Tuple.Create(
                effective,
                effective != null && !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private ValueTuple<byte[], bool> OnTargetEraseWithStatus(long offset, int spanSize, byte[] preErase)
        {
            var effective = OnTargetErase(offset, spanSize, preErase);
            return ValueTuple.Create(effective, effective != null && !lastOperationInterrupted);
        }

        private Tuple<byte[], bool> OnTargetEraseWithStatusTuple(long offset, int spanSize, byte[] preErase)
        {
            var effective = OnTargetErase(offset, spanSize, preErase);
            return Tuple.Create(effective, effective != null && !lastOperationInterrupted);
        }

        private ValueTuple<byte[], bool, bool[]> OnTargetEraseWithUnitStatus(long offset, int spanSize, byte[] preErase)
        {
            var effective = OnTargetErase(offset, spanSize, preErase);
            return ValueTuple.Create(
                effective,
                effective != null && !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private Tuple<byte[], bool, bool[]> OnTargetEraseWithUnitStatusTuple(long offset, int spanSize, byte[] preErase)
        {
            var effective = OnTargetErase(offset, spanSize, preErase);
            return Tuple.Create(
                effective,
                effective != null && !lastOperationInterrupted,
                CloneBools(lastOperationRewrittenUnits));
        }

        private byte[] OnTargetProgramSpan(long offset, int width, byte[] preBytes, byte[] intendedBytes)
        {
            if(intendedBytes == null || width <= 0)
            {
                lastOperationInterrupted = false;
                lastOperationRewrittenUnits = new bool[0];
                return intendedBytes;
            }
            if(intendedBytes.Length != width)
            {
                var trimmed = new byte[width];
                Array.Copy(intendedBytes, 0, trimmed, 0, Math.Min(width, intendedBytes.Length));
                intendedBytes = trimmed;
            }
            if(preBytes != null && preBytes.Length != width)
            {
                var trimmedPre = new byte[width];
                Array.Copy(preBytes, 0, trimmedPre, 0, Math.Min(width, preBytes.Length));
                preBytes = trimmedPre;
            }
            return OnTargetProgram(offset, preBytes, intendedBytes);
        }

        private void OnTargetWordProgrammed(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            if(inHostBackingAccess || intendedBytes == null || intendedBytes.Length == 0)
            {
                return;
            }
            var effective = OnTargetProgram(offset, preBytes, intendedBytes);
            if(effective == null)
            {
                // Post-cut write suppression: restore pre-write bytes to backing store.
                if(preBytes != null && preBytes.Length == intendedBytes.Length)
                {
                    WriteBackingRaw(offset, preBytes, 0, preBytes.Length);
                }
            }
            else if(!BytesEqual(effective, intendedBytes))
            {
                WriteBackingRaw(offset, effective, 0, effective.Length);
            }
        }

        private byte[] OnTargetProgram(long offset, byte[] preBytes, byte[] intendedBytes)
        {
            return OnTargetProgramCore(offset, preBytes, intendedBytes, true);
        }

        private byte[] OnTargetProgramCore(long offset, byte[] preBytes, byte[] intendedBytes, bool syncOuterBacking)
        {
            lastOperationInterrupted = false;
            lastOperationEffectiveOffset = offset;
            lastOperationEffectiveBytes = intendedBytes != null ? CloneBytes(intendedBytes) : null;
            lastOperationSubUnitExpanded = false;
            if(intendedBytes == null || intendedBytes.Length == 0 || !ValidRange(offset, intendedBytes.Length))
            {
                lastOperationRewrittenUnits = new bool[0];
                return intendedBytes;
            }
            var writeLen = intendedBytes.Length;
            var firstUnit = AlignDown(offset, ProgramUnitSize);
            var lastUnit = AlignDown(offset + writeLen - 1, ProgramUnitSize);
            var unitCount = checked((int)(((lastUnit - firstUnit) / ProgramUnitSize) + 1));
            if(inHostBackingAccess)
            {
                lastOperationRewrittenUnits = MakeUnitFlags(unitCount, true);
                return intendedBytes;
            }
            var writePc = CurrentCpuPc();

            if(Wear.Enabled && !FaultEverFired && Wear.RejectProgram(offset, writeLen, writePc))
            {
                lastOperationRewrittenUnits = new bool[unitCount];
                lastOperationEffectiveBytes = null;
                return null;
            }

            if(!trackingStarted)
            {
                ClearUncorrectableRange(offset, writeLen);
                lastOperationRewrittenUnits = MakeUnitFlags(unitCount, true);
                return intendedBytes;
            }

            if(!PassthroughMode && AnyFaultFired)
            {
                // Power has already been cut; drop all subsequent writes cleanly.
                lastOperationInterrupted = true;
                lastOperationRewrittenUnits = new bool[unitCount];
                lastOperationEffectiveBytes = null;
                return null;
            }

            // Expand sub-unit or multi-unit writes to ProgramUnitSize boundaries
            // so fault evidence and ProgramTrace remain exact.
            var rewrittenUnits = new bool[unitCount];
            var resultBytes = CloneBytes(intendedBytes);
            var writeEnd = offset + writeLen;
            var unitPostBuffers = new byte[unitCount][];
            var outerModified = false;
            List<Tuple<long, byte[], int, int>> outerPatches = null;
            var hasDeferredFaultCapture = false;
            ulong faultCaptureWriteIndex = 0;
            long faultCaptureUnitOffset = 0;
            byte[] faultCaptureIntendedUnit = null;
            byte[] faultCapturePreUnit = null;
            byte[] faultCapturePostUnit = null;

            for(var unitIdx = 0; unitIdx < unitCount; unitIdx++)
            {
                var unitOffset = firstUnit + (long)unitIdx * ProgramUnitSize;
                if(!ValidRange(unitOffset, ProgramUnitSize))
                {
                    continue;
                }
                var uStart = Math.Max(offset, unitOffset);
                var uEnd = Math.Min(writeEnd, unitOffset + ProgramUnitSize);
                var uLen = checked((int)(uEnd - uStart));
                var inUnit = checked((int)(uStart - unitOffset));
                var inWrite = checked((int)(uStart - offset));

                byte[] preUnit;
                byte[] intendedUnit;
                if(unitOffset == offset && writeLen == ProgramUnitSize && preBytes != null && preBytes.Length == ProgramUnitSize)
                {
                    preUnit = CloneBytes(preBytes);
                    intendedUnit = CloneBytes(intendedBytes);
                }
                else
                {
                    preUnit = ReadBackingRaw(unitOffset, ProgramUnitSize);
                    if(preBytes != null && preBytes.Length >= inWrite + uLen)
                    {
                        Array.Copy(preBytes, inWrite, preUnit, inUnit, uLen);
                    }
                    intendedUnit = CloneBytes(preUnit);
                    Array.Copy(intendedBytes, inWrite, intendedUnit, inUnit, uLen);
                }

                if(readSetTracker.Enabled && readSetTracker.Complete)
                {
                    if(uLen == ProgramUnitSize)
                    {
                        readSetTracker.RecordWrite(unitOffset, ProgramUnitSize, false);
                    }
                    else
                    {
                        readSetTracker.RecordPartialUnitWrite(unitOffset, ProgramUnitSize, uStart, uLen);
                    }
                }

                if(!PassthroughMode && AnyFaultFired)
                {
                    // An earlier unit in this multi-unit write triggered a power cut;
                    // leave subsequent units at their pre-write contents.
                    Array.Copy(preUnit, inUnit, resultBytes, inWrite, uLen);
                    unitPostBuffers[unitIdx] = preUnit;
                    continue;
                }

                var writeIndex = TotalWordWrites + 1;
                TotalWordWrites = writeIndex;
                var writeCtx = TraceWritePc ? CaptureCpuCallContext(writePc) : null;
                if(!string.IsNullOrEmpty(writeCtx))
                {
                    writeCallContexts[writeIndex] = writeCtx;
                }
                if(WriteTraceEnabled || TraceWrites)
                {
                    writeTrace.Add(new WriteTraceEntry(
                        writeIndex, unitOffset, LowValue(intendedUnit), ProgramUnitSize, writePc));
                }

                var faulted = !PassthroughMode && writeIndex == faultAtWordWrite;
                byte[] postUnit;
                if(faulted)
                {
                    var markedBefore = uncorrectableWords.Contains(unitOffset);
                    lastFaultMarkedUncorrectable = false;
                    postUnit = ApplyProgramFault(unitOffset, preUnit, intendedUnit, writeIndex);
                    var untouchedProgramCut = WriteFaultMode == 0 && mramTornWordMode == "untouched";
                    var unitRewritten = WriteFaultMode != 6 && WriteFaultMode != 3 && !untouchedProgramCut;
                    rewrittenUnits[unitIdx] = unitRewritten;
                    if(WriteFaultMode == 0 && mramTornWordMode == "uncorrectable")
                    {
                        lastFaultMarkedUncorrectable = true;
                    }
                    else if(unitRewritten && markedBefore)
                    {
                        if(uncorrectableWords.Remove(unitOffset) && uncorrectableWords.Count == 0)
                        {
                            SyncUncorrectableHookBinding();
                            SyncReadHookBinding();
                        }
                    }

                    LastFaultInjected = true;
                    FaultFired = true;
                    if(WriteFaultMode == 0)
                    {
                        FaultEverFired = true;
                    }
                    LastFaultAddress = checked((uint)(ProgramAddressBase + (ulong)unitOffset));
                    LastFaultPC = writePc;
                    LastFaultCallContext = writeCtx;
                    Array.Copy(postUnit, inUnit, resultBytes, inWrite, uLen);
                    hasDeferredFaultCapture = true;
                    faultCaptureWriteIndex = writeIndex;
                    faultCaptureUnitOffset = unitOffset;
                    faultCaptureIntendedUnit = intendedUnit;
                    faultCapturePreUnit = preUnit;
                    faultCapturePostUnit = postUnit;

                    if(uLen < ProgramUnitSize && SubUnitOuterBytesChanged(preUnit, postUnit, inUnit, uLen))
                    {
                        outerModified = true;
                        if(syncOuterBacking)
                        {
                            if(outerPatches == null)
                            {
                                outerPatches = new List<Tuple<long, byte[], int, int>>();
                            }
                            if(inUnit > 0)
                            {
                                outerPatches.Add(Tuple.Create(unitOffset, CloneBytes(postUnit), 0, inUnit));
                            }
                            var suffixOffset = inUnit + uLen;
                            var suffixLen = ProgramUnitSize - suffixOffset;
                            if(suffixLen > 0)
                            {
                                outerPatches.Add(Tuple.Create(unitOffset + suffixOffset, CloneBytes(postUnit), suffixOffset, suffixLen));
                            }
                        }
                    }

                    if(FaultRequiresImmediateStop)
                    {
                        lastOperationInterrupted = true;
                        ScheduleDeferredPowerLossHalt();
                    }
                }
                else
                {
                    postUnit = intendedUnit;
                    rewrittenUnits[unitIdx] = true;
                    if(uncorrectableWords.Remove(unitOffset) && uncorrectableWords.Count == 0)
                    {
                        SyncUncorrectableHookBinding();
                        SyncReadHookBinding();
                    }
                    if(WordWear.Enabled)
                    {
                        // A completed program counts toward the unit's wear;
                        // past the uncorrectable count it is marked again
                        // after every program.
                        var correctableBefore = WordWear.CorrectableUnits;
                        if(!AnyFaultFired && WordWear.RecordProgram(unitOffset))
                        {
                            MarkWordUncorrectableInternal(unitOffset);
                        }
                        if(WordWear.CorrectableUnits != correctableBefore)
                        {
                            SyncReadHookBinding();
                        }
                    }
                }

                unitPostBuffers[unitIdx] = postUnit;
                TraceTimes.Record(false, writeIndex);
                programTrace.Add(new ProgramTraceEntry(
                    writeIndex, unitOffset, ProgramUnitSize,
                    CloneBytes(intendedUnit), CloneBytes(preUnit),
                    CloneBytes(postUnit), faulted, writePc));
            }

            if(hasDeferredFaultCapture)
            {
                CaptureFaultEvidence(
                    faultCaptureWriteIndex,
                    faultCaptureUnitOffset,
                    faultCaptureIntendedUnit,
                    faultCapturePreUnit,
                    faultCapturePostUnit,
                    offset,
                    resultBytes);
            }

            if(outerModified)
            {
                var expanded = new byte[unitCount * ProgramUnitSize];
                for(var idx = 0; idx < unitCount; idx++)
                {
                    var uOff = firstUnit + (long)idx * ProgramUnitSize;
                    var uBuf = unitPostBuffers[idx] ?? ReadBackingRaw(uOff, ProgramUnitSize);
                    Array.Copy(uBuf, 0, expanded, idx * ProgramUnitSize, Math.Min(ProgramUnitSize, uBuf.Length));
                }
                lastOperationEffectiveOffset = firstUnit;
                lastOperationEffectiveBytes = expanded;
                lastOperationSubUnitExpanded = true;

                if(syncOuterBacking && outerPatches != null)
                {
                    EnsureBackingDelegates();
                    if(rawWriteDelegate != null)
                    {
                        foreach(var patch in outerPatches)
                        {
                            WriteBackingRaw(patch.Item1, patch.Item2, patch.Item3, patch.Item4);
                        }
                    }
                    else
                    {
                        subUnitOuterSyncWarnings++;
                        this.Log(
                            LogLevel.Warning,
                            "Sub-unit program fault at offset 0x{0:X} (len={1}) modified outer bytes of {2}-byte program unit [0x{3:X}..0x{4:X}), but target exposes no raw write method; pass whole program units or bind an offset-returning ProgramHook.",
                            offset,
                            writeLen,
                            ProgramUnitSize,
                            firstUnit,
                            firstUnit + (long)unitCount * ProgramUnitSize);
                    }
                }
            }
            else
            {
                lastOperationEffectiveOffset = offset;
                lastOperationEffectiveBytes = CloneBytes(resultBytes);
                lastOperationSubUnitExpanded = false;
            }

            lastOperationRewrittenUnits = rewrittenUnits;
            return resultBytes;
        }

        private static bool SubUnitOuterBytesChanged(byte[] preUnit, byte[] postUnit, int inUnit, int uLen)
        {
            if(preUnit == null || postUnit == null)
            {
                return false;
            }
            var limit = Math.Min(preUnit.Length, postUnit.Length);
            var end = inUnit + uLen;
            for(var i = 0; i < limit; i++)
            {
                if(i >= inUnit && i < end)
                {
                    continue;
                }
                if(preUnit[i] != postUnit[i])
                {
                    return true;
                }
            }
            return false;
        }

        private void OnTargetBlockErased(long offset, int spanSize, byte[] preErase)
        {
            if(inHostBackingAccess || spanSize <= 0 || !ValidRange(offset, spanSize))
            {
                return;
            }
            var effective = OnTargetErase(offset, spanSize, preErase);
            if(effective == null)
            {
                if(preErase != null && preErase.Length == spanSize)
                {
                    WriteBackingRaw(offset, preErase, 0, spanSize);
                }
                return;
            }
            var expectedErased = MakeErasedBuffer(spanSize);
            if(!BytesEqual(effective, expectedErased))
            {
                WriteBackingRaw(offset, effective, 0, effective.Length);
            }
        }

        private byte[] OnTargetErase(long offset, int spanSize, byte[] preErase)
        {
            lastOperationInterrupted = false;
            if(spanSize <= 0 || !ValidRange(offset, spanSize))
            {
                lastOperationRewrittenUnits = new bool[0];
                return MakeErasedBuffer(Math.Max(0, spanSize));
            }
            var unitCount = ComputeUnitCount(offset, spanSize);
            if(inHostBackingAccess)
            {
                lastOperationRewrittenUnits = MakeUnitFlags(unitCount, true);
                return MakeErasedBuffer(spanSize);
            }
            var erasePc = CurrentCpuPc();

            if(Wear.Enabled && !EraseFaultFired)
            {
                Wear.RecordErase(offset, spanSize, erasePc);
            }

            if(!trackingStarted)
            {
                ClearUncorrectableRange(offset, spanSize);
                lastOperationRewrittenUnits = MakeUnitFlags(unitCount, true);
                return MakeErasedBuffer(spanSize);
            }

            if(!PassthroughMode && AnyFaultFired)
            {
                lastOperationInterrupted = true;
                lastOperationRewrittenUnits = new bool[unitCount];
                return null;
            }

            var preBuf = (preErase != null && preErase.Length == spanSize)
                ? CloneBytes(preErase)
                : ReadBackingRaw(offset, spanSize);
            var eraseCtx = TraceWritePc ? CaptureCpuCallContext(erasePc) : null;
            var eraseIndex = TotalPageErases + 1;
            TotalPageErases = eraseIndex;

            if(EraseTraceEnabled || TraceWrites || (!PassthroughMode && faultAtPageErase != ulong.MaxValue))
            {
                TraceTimes.Record(true, eraseIndex);
                eraseTrace.Add(new EraseTraceEntry(
                    eraseIndex, offset, TotalWordWrites, spanSize, erasePc));
                if(!string.IsNullOrEmpty(eraseCtx))
                {
                    eraseCallContexts[eraseIndex] = eraseCtx;
                }
            }

            if(!PassthroughMode && eraseIndex == faultAtPageErase)
            {
                lastFaultMarkedUncorrectable = false;
                bool[] rewrittenUnits;
                var postErase = ApplyTornEraseSpan(offset, spanSize, preBuf, eraseIndex, out rewrittenUnits);
                lastOperationRewrittenUnits = rewrittenUnits;
                var intendedErase = MakeErasedBuffer(spanSize);
                EraseFaultFired = true;
                LastFaultInjected = true;
                LastFaultAddress = checked((uint)(ProgramAddressBase + (ulong)offset));
                LastFaultPC = erasePc;
                LastFaultCallContext = eraseCtx;
                lastFaultWriteIndex = 0;
                lastFaultEraseIndex = eraseIndex;
                lastFaultOffset = offset;
                lastFaultProgramAddress = ProgramAddressBase + (ulong)offset;
                lastFaultProgramWidth = spanSize;
                lastFaultIntendedBytes = intendedErase;
                lastFaultPreProgramBytes = CloneBytes(preBuf);
                lastFaultPostFaultBytes = CloneBytes(postErase);
                faultMemorySnapshot = BuildPatchedSnapshot(offset, postErase);
                faultUncorrectableWords.Clear();
                faultUncorrectableWords.AddRange(uncorrectableWords);
                lastOperationInterrupted = true;
                ScheduleDeferredPowerLossHalt();
                return postErase;
            }

            ClearUncorrectableRange(offset, spanSize);
            if(readSetTracker.Enabled && readSetTracker.Complete)
            {
                readSetTracker.RecordErase(offset, spanSize);
            }
            lastOperationRewrittenUnits = MakeUnitFlags(unitCount, true);
            return MakeErasedBuffer(spanSize);
        }

        // -------------------------------------------------------------------
        // tlib-safe deferred power-loss CPU halt
        // -------------------------------------------------------------------

        private void ClearPendingCutHook()
        {
            if(pendingCutHookCpu != null && pendingCutHook != null)
            {
                try
                {
                    pendingCutHookCpu.RemoveHook(pendingCutHookPc, pendingCutHook);
                }
                catch
                {
                    // Ignore teardown/reset races.
                }
            }
            pendingCutHookCpu = null;
            pendingCutHook = null;
            pendingCutHookPc = 0;
        }

        private ulong NextInstructionAddress(ICPU cpu, ulong pc)
        {
            var alignedPc = pc & ~1UL;
            var bus = cachedSystemBus;
            if(bus == null && machine != null && machine.IsRegistered(this))
            {
                bus = machine.GetSystemBus(this);
                cachedSystemBus = bus;
            }
            if(cpu is CortexM)
            {
                if(bus != null)
                {
                    try
                    {
                        var hw = bus.ReadWord(alignedPc, cpu);
                        return alignedPc + (hw >= 0xE800 ? 4UL : 2UL);
                    }
                    catch
                    {
                        return alignedPc + 2UL;
                    }
                }
                return alignedPc + 2UL;
            }
            var typeName = cpu.GetType().Name;
            if(typeName.IndexOf("RiscV", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                if(bus != null)
                {
                    try
                    {
                        var hw = bus.ReadWord(alignedPc, cpu);
                        return alignedPc + ((hw & 0x3) != 0x3 ? 2UL : 4UL);
                    }
                    catch
                    {
                        return alignedPc + 4UL;
                    }
                }
                return alignedPc + 4UL;
            }
            return pc + 4UL;
        }

        private void ScheduleDeferredPowerLossHalt()
        {
            if(!HaltOnCut || machine == null || deferredHaltPending)
            {
                return;
            }
            var targetCpu = CutCpu;
            ulong activePc = 0UL;
            ICPU activeCpu = null;
            if(TryGetActiveCpu(out activeCpu, out activePc) && targetCpu == null)
            {
                targetCpu = activeCpu;
            }
            if(targetCpu == null)
            {
                return;
            }
            var expectedGen = cutGeneration;
            deferredHaltPending = true;

            // When executing inside a tlib bus-write callback on the CPU's own
            // thread, install a one-shot hook at the immediately following
            // instruction and call RequestTranslationBlockRestart() so tlib
            // unwinds the current translation block after the cut store and
            // halts before any post-cut guest instruction can execute.
            var tcpu = targetCpu as TranslationCPU;
            if(tcpu != null && tcpu.OnPossessedThread)
            {
                var curPc = ReferenceEquals(activeCpu, targetCpu)
                    ? activePc
                    : targetCpu.PC.RawValue;
                var nextPc = NextInstructionAddress(targetCpu, curPc);
                ClearPendingCutHook();
                pendingCutHookCpu = tcpu;
                pendingCutHookPc = nextPc;
                pendingCutHook = (hookCpu, _addr) =>
                {
                    if(cutGeneration != expectedGen || PassthroughMode || !FaultRequiresImmediateStop)
                    {
                        return;
                    }
                    if(deferredHaltPending)
                    {
                        deferredHaltPending = false;
                        deferredHaltCount++;
                    }
                    hookCpu.IsHalted = true;
                };
                tcpu.AddHook(nextPc, pendingCutHook);
                tcpu.RequestTranslationBlockRestart(true);
            }

            // Always schedule a synced-state cleanup/fallback so the one-shot
            // hook is removed cleanly and non-CPU or redirected cuts still halt.
            machine.LocalTimeSource.ExecuteInNearestSyncedState(_ =>
            {
                ClearPendingCutHook();
                if(!deferredHaltPending)
                {
                    return;
                }
                deferredHaltPending = false;
                if(cutGeneration != expectedGen || PassthroughMode || !FaultRequiresImmediateStop)
                {
                    return;
                }
                deferredHaltCount++;
                targetCpu.IsHalted = true;
            });
        }

        // -------------------------------------------------------------------
        // Fault & torn-word transformation (canonical Tardigrade 32-bit LCG)
        // -------------------------------------------------------------------

        private byte[] ApplyProgramFault(long unitOffset, byte[] preProgram, byte[] intended, ulong writeIndex)
        {
            var result = CloneBytes(intended);
            if(WriteFaultMode == 1)
            {
                var seed = CorruptionSeed != 0
                    ? CorruptionSeed
                    : (uint)(writeIndex ^ (ulong)unitOffset);
                for(var index = 0; index < result.Length; index++)
                {
                    seed = FaultTracker.NextLcg(ref seed);
                    if((seed & 0x7) == 0)
                    {
                        seed = FaultTracker.NextLcg(ref seed);
                        var mask = (byte)(seed >> 16);
                        result[index] ^= mask == 0 ? (byte)1 : mask;
                    }
                }
            }
            else if(WriteFaultMode == 6 || WriteFaultMode == 3)
            {
                result = CloneBytes(preProgram);
                DriverErrorFired = WriteFaultMode == 6;
            }
            else
            {
                switch(mramTornWordMode)
                {
                    case "half_retain":
                        var retainSplit = ProgramUnitSize / 2;
                        for(var index = retainSplit; index < ProgramUnitSize; index++)
                        {
                            result[index] = preProgram[index];
                        }
                        break;
                    case "untouched":
                        result = CloneBytes(preProgram);
                        break;
                    case "erased":
                        for(var index = 0; index < ProgramUnitSize; index++)
                        {
                            result[index] = EraseFill;
                        }
                        break;
                    case "programmed":
                        result = CloneBytes(intended);
                        break;
                    case "uncorrectable":
                        result = CloneBytes(preProgram);
                        MarkWordUncorrectableInternal(unitOffset);
                        break;
                    case "corrupted":
                        result = CloneBytes(intended);
                        ApplyCorruptedTornWord(result, writeIndex, unitOffset, EffectiveMramTornWordSeed());
                        break;
                    default:
                        var partial = ProgramUnitSize / 2;
                        for(var index = partial; index < ProgramUnitSize; index++)
                        {
                            result[index] = EraseFill;
                        }
                        break;
                }
            }
            return result;
        }

        private byte[] ApplyTornEraseSpan(long offset, int spanSize, byte[] preErase, ulong eraseIndex,
                                          out bool[] rewrittenUnits)
        {
            var firstUnit = AlignDown(offset, ProgramUnitSize);
            var unitCount = ComputeUnitCount(offset, spanSize);
            rewrittenUnits = new bool[unitCount];

            if(EraseFaultMode == 1)
            {
                var multiResult = CloneBytes(preErase);
                var halfSpan = Math.Max(1, spanSize / 2);
                for(var i = 0; i < halfSpan; i++)
                {
                    multiResult[i] = EraseFill;
                }
                ClearUncorrectableRange(offset, halfSpan);
                MarkUnitsInByteRange(rewrittenUnits, firstUnit, offset, halfSpan);
                var quarterSpan = Math.Max(1, spanSize / 4);
                var neighbor = offset + spanSize;
                if(ValidRange(neighbor, quarterSpan))
                {
                    WriteBackingRaw(neighbor, MakeErasedBuffer(quarterSpan), 0, quarterSpan);
                    ClearUncorrectableRange(neighbor, quarterSpan);
                }
                return multiResult;
            }

            byte[] result;
            switch(mramTornWordMode)
            {
                case "untouched":
                    result = CloneBytes(preErase);
                    break;
                case "erased":
                case "programmed":
                    result = MakeErasedBuffer(spanSize);
                    ClearUncorrectableRange(offset, spanSize);
                    rewrittenUnits = MakeUnitFlags(unitCount, true);
                    break;
                case "uncorrectable":
                    result = CloneBytes(preErase);
                    var lastUnit = AlignDown(offset + spanSize - 1, ProgramUnitSize);
                    for(var unit = firstUnit; unit <= lastUnit; unit += ProgramUnitSize)
                    {
                        MarkWordUncorrectableInternal(unit);
                    }
                    lastFaultMarkedUncorrectable = true;
                    rewrittenUnits = MakeUnitFlags(unitCount, true);
                    break;
                case "corrupted":
                    result = MakeErasedBuffer(spanSize);
                    ClearUncorrectableRange(offset, spanSize);
                    rewrittenUnits = MakeUnitFlags(unitCount, true);
                    var cLast = AlignDown(offset + spanSize - 1, ProgramUnitSize);
                    for(var unit = firstUnit; unit <= cLast; unit += ProgramUnitSize)
                    {
                        var segStart = Math.Max(offset, unit);
                        var segEnd = Math.Min(offset + spanSize, unit + ProgramUnitSize);
                        var segLen = checked((int)(segEnd - segStart));
                        var unitBytes = new byte[segLen];
                        Array.Copy(result, checked((int)(segStart - offset)), unitBytes, 0, segLen);
                        ApplyCorruptedTornWord(unitBytes, eraseIndex, unit, EffectiveMramTornWordSeed());
                        Array.Copy(unitBytes, 0, result, checked((int)(segStart - offset)), segLen);
                    }
                    break;
                default:
                    result = CloneBytes(preErase);
                    var half = spanSize / 2;
                    if(half <= 0 && spanSize > 0)
                    {
                        half = spanSize;
                    }
                    for(var i = 0; i < half; i++)
                    {
                        result[i] = EraseFill;
                    }
                    if(half > 0)
                    {
                        ClearUncorrectableRange(offset, half);
                        MarkUnitsInByteRange(rewrittenUnits, firstUnit, offset, half);
                    }
                    break;
            }
            return result;
        }

        public static void ApplyCorruptedTornWord(byte[] wordBytes, ulong writeIndex,
                                                  long wordOffset, uint seedValue)
        {
            var totalBits = wordBytes.Length * 8;
            if(totalBits <= 0)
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

        // -------------------------------------------------------------------
        // Reflection binding for decoupled standalone target peripherals
        // -------------------------------------------------------------------

        private void EnsureBackingDelegates()
        {
            if(targetPeripheral != null && !backingDelegatesBound)
            {
                BindBackingDelegates(targetPeripheral);
            }
        }

        private void ClearBackingDelegates()
        {
            backingDelegatesBound = false;
            rawReadDelegate = null;
            rawWriteDelegate = null;
            targetSizeGetter = null;
            readHookToggler = null;
            uncorrectableHookToggler = null;
            observedRangesMirror = null;
            cachedSystemBus = null;
            targetHandlesUncorrectableExplicitly = false;
        }

        private void BindBackingDelegates(IPeripheral target)
        {
            var t = target.GetType();
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;

            var sizeProp = t.GetProperty("Size", flags) ?? t.GetProperty("FlashSize", flags);
            if(sizeProp != null && sizeProp.CanRead)
            {
                targetSizeGetter = () => Convert.ToInt64(sizeProp.GetValue(target, null));
            }

            // Preferred raw backing read delegates (zero reflection per call).
            rawReadDelegate = TryBindReadMethod(target, t, "RawReadBytes")
                ?? TryBindReadMethod(target, t, "ReadBackingBytes")
                ?? TryBindReadMethod(target, t, "ReadBytes");
            if(rawReadDelegate == null && target is IBytePeripheral bytePeriph)
            {
                rawReadDelegate = (off, cnt) =>
                {
                    var buf = new byte[cnt];
                    for(var i = 0; i < cnt; i++)
                    {
                        buf[i] = bytePeriph.ReadByte(off + i);
                    }
                    return buf;
                };
            }

            rawWriteDelegate = TryBindWriteMethod(target, t, "RawWriteBytes")
                ?? TryBindWriteMethod(target, t, "WriteBackingBytes")
                ?? TryBindWriteMethod(target, t, "WriteBytes");
            if(rawWriteDelegate == null && target is IBytePeripheral byteWriter)
            {
                rawWriteDelegate = (off, arr, idx, cnt) =>
                {
                    for(var i = 0; i < cnt; i++)
                    {
                        byteWriter.WriteByte(off + i, arr[idx + i]);
                    }
                };
            }

            // Build zero-reflection dynamic togglers for ReadHook/MemoryRead and
            // UncorrectableReadHook so the target peripheral stays on its fast path
            // whenever no read consumer or uncorrectable word is active.
            readHookToggler = BuildReadHookToggler(target, t);
            uncorrectableHookToggler = BuildUncorrectableHookToggler(target, t, out targetHandlesUncorrectableExplicitly);
            var rangeMirrorMethod = t.GetMethod("SetObservedReadRanges", flags, null, new[] { typeof(string) }, null);
            observedRangesMirror = rangeMirrorMethod != null
                ? (Action<string>)Delegate.CreateDelegate(typeof(Action<string>), target, rangeMirrorMethod)
                : null;
            backingDelegatesBound = true;
        }

        private Action<bool> BuildReadHookToggler(IPeripheral target, Type t)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;
            Action<bool> toggler = null;

            var readProp = t.GetProperty("ReadHook", flags);
            if(readProp != null && readProp.CanWrite)
            {
                var setMethod = readProp.GetSetMethod(false);
                if(setMethod != null && readProp.PropertyType == typeof(Action<long, int, bool>))
                {
                    var setter = (Action<Action<long, int, bool>>)Delegate.CreateDelegate(
                        typeof(Action<Action<long, int, bool>>), target, setMethod);
                    Action<long, int, bool> handler = OnTargetRead;
                    toggler += enable => setter(enable ? handler : null);
                }
                else if(setMethod != null && readProp.PropertyType == typeof(Action<long, int>))
                {
                    var setter = (Action<Action<long, int>>)Delegate.CreateDelegate(
                        typeof(Action<Action<long, int>>), target, setMethod);
                    Action<long, int> handler = OnTargetRead2;
                    toggler += enable => setter(enable ? handler : null);
                }
            }

            var readEvt = t.GetEvent("MemoryRead", flags);
            if(readEvt != null)
            {
                var addMethod = readEvt.GetAddMethod(false);
                var removeMethod = readEvt.GetRemoveMethod(false);
                if(addMethod != null && removeMethod != null)
                {
                    if(readEvt.EventHandlerType == typeof(Action<long, int, bool>))
                    {
                        var adder = (Action<Action<long, int, bool>>)Delegate.CreateDelegate(
                            typeof(Action<Action<long, int, bool>>), target, addMethod);
                        var remover = (Action<Action<long, int, bool>>)Delegate.CreateDelegate(
                            typeof(Action<Action<long, int, bool>>), target, removeMethod);
                        Action<long, int, bool> handler = OnTargetRead;
                        toggler += enable =>
                        {
                            remover(handler);
                            if(enable)
                            {
                                adder(handler);
                            }
                        };
                    }
                    else if(readEvt.EventHandlerType == typeof(Action<long, int>))
                    {
                        var adder = (Action<Action<long, int>>)Delegate.CreateDelegate(
                            typeof(Action<Action<long, int>>), target, addMethod);
                        var remover = (Action<Action<long, int>>)Delegate.CreateDelegate(
                            typeof(Action<Action<long, int>>), target, removeMethod);
                        Action<long, int> handler = OnTargetRead2;
                        toggler += enable =>
                        {
                            remover(handler);
                            if(enable)
                            {
                                adder(handler);
                            }
                        };
                    }
                }
            }

            return toggler;
        }

        private Action<bool> BuildUncorrectableHookToggler(IPeripheral target, Type t, out bool supported)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;
            supported = false;
            Action<bool> toggler = null;

            var uncProp = t.GetProperty("UncorrectableReadHook", flags)
                ?? t.GetProperty("IsWordUncorrectableHook", flags);
            if(uncProp != null && uncProp.CanWrite)
            {
                var setMethod = uncProp.GetSetMethod(false);
                if(setMethod != null)
                {
                    if(uncProp.PropertyType == typeof(Func<long, int, bool>))
                    {
                        var setter = (Action<Func<long, int, bool>>)Delegate.CreateDelegate(
                            typeof(Action<Func<long, int, bool>>), target, setMethod);
                        Func<long, int, bool> handler = OnTargetUncorrectableRead;
                        supported = true;
                        toggler += enable => setter(enable ? handler : null);
                    }
                    else if(uncProp.PropertyType == typeof(Func<long, bool>))
                    {
                        var setter = (Action<Func<long, bool>>)Delegate.CreateDelegate(
                            typeof(Action<Func<long, bool>>), target, setMethod);
                        Func<long, bool> handler = OnTargetUncorrectableRead1;
                        supported = true;
                        toggler += enable => setter(enable ? handler : null);
                    }
                }
            }

            var queryProp = t.GetProperty("QueryUncorrectableReadHook", flags);
            if(queryProp != null && queryProp.CanWrite)
            {
                var setMethod = queryProp.GetSetMethod(false);
                if(setMethod != null)
                {
                    if(queryProp.PropertyType == typeof(Func<long, int, bool>))
                    {
                        var setter = (Action<Func<long, int, bool>>)Delegate.CreateDelegate(
                            typeof(Action<Func<long, int, bool>>), target, setMethod);
                        Func<long, int, bool> handler = OnTargetQueryUncorrectableRead;
                        supported = true;
                        toggler += enable => setter(enable ? handler : null);
                    }
                    else if(queryProp.PropertyType == typeof(Func<long, bool>))
                    {
                        var setter = (Action<Func<long, bool>>)Delegate.CreateDelegate(
                            typeof(Action<Func<long, bool>>), target, setMethod);
                        Func<long, bool> handler = OnTargetQueryUncorrectableRead1;
                        supported = true;
                        toggler += enable => setter(enable ? handler : null);
                    }
                }
            }

            return toggler;
        }

        private static Func<long, int, byte[]> TryBindReadMethod(object target, Type type, string name)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;
            var m2 = type.GetMethod(name, flags, null, new[] { typeof(long), typeof(int) }, null);
            if(m2 != null && m2.ReturnType == typeof(byte[]))
            {
                return (Func<long, int, byte[]>)Delegate.CreateDelegate(
                    typeof(Func<long, int, byte[]>), target, m2);
            }
            var m3 = type.GetMethod(name, flags, null, new[] { typeof(long), typeof(int), typeof(IPeripheral) }, null);
            if(m3 != null && m3.ReturnType == typeof(byte[]))
            {
                var d3 = (Func<long, int, IPeripheral, byte[]>)Delegate.CreateDelegate(
                    typeof(Func<long, int, IPeripheral, byte[]>), target, m3);
                return (off, cnt) => d3(off, cnt, null);
            }
            return null;
        }

        private static Action<long, byte[], int, int> TryBindWriteMethod(object target, Type type, string name)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;
            var m4 = type.GetMethod(name, flags, null, new[] { typeof(long), typeof(byte[]), typeof(int), typeof(int) }, null);
            if(m4 != null)
            {
                return (Action<long, byte[], int, int>)Delegate.CreateDelegate(
                    typeof(Action<long, byte[], int, int>), target, m4);
            }
            var m5 = type.GetMethod(name, flags, null, new[] { typeof(long), typeof(byte[]), typeof(int), typeof(int), typeof(IPeripheral) }, null);
            if(m5 != null)
            {
                var d5 = (Action<long, byte[], int, int, IPeripheral>)Delegate.CreateDelegate(
                    typeof(Action<long, byte[], int, int, IPeripheral>), target, m5);
                return (off, arr, idx, cnt) => d5(off, arr, idx, cnt, null);
            }
            var m2 = type.GetMethod(name, flags, null, new[] { typeof(long), typeof(byte[]) }, null);
            if(m2 != null)
            {
                var d2 = (Action<long, byte[]>)Delegate.CreateDelegate(
                    typeof(Action<long, byte[]>), target, m2);
                return (off, arr, idx, cnt) =>
                {
                    if(idx == 0 && cnt == arr.Length)
                    {
                        d2(off, arr);
                        return;
                    }
                    var slice = new byte[cnt];
                    Array.Copy(arr, idx, slice, 0, cnt);
                    d2(off, slice);
                };
            }
            return null;
        }

        private void BindTargetHooks(IPeripheral target)
        {
            var t = target.GetType();
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;

            // ReadHook/MemoryRead and UncorrectableReadHook are bound dynamically
            // via SyncReadHookBinding() and SyncUncorrectableHookBinding() only
            // while an active consumer or uncorrectable word exists.

            // Operation interruption query hook (returns true when a halting cut fired).
            var interruptedProp = t.GetProperty("OperationInterruptedHook", flags);
            if(interruptedProp != null && interruptedProp.CanWrite
               && interruptedProp.PropertyType == typeof(Func<bool>))
            {
                interruptedProp.SetValue(target, (Func<bool>)OnQueryOperationInterrupted, null);
            }

            // Program hook property or CLR event.
            var progProp = t.GetProperty("ProgramHook", flags);
            if(progProp != null && progProp.CanWrite)
            {
                if(progProp.PropertyType == typeof(Func<long, byte[], byte[], byte[]>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], byte[]>)OnTargetProgram, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, int, byte[], byte[], byte[]>))
                {
                    progProp.SetValue(target, (Func<long, int, byte[], byte[], byte[]>)OnTargetProgramSpan, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<byte[], bool>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<byte[], bool>>)OnTargetProgramWithStatus, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<byte[], bool>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], Tuple<byte[], bool>>)OnTargetProgramWithStatusTuple, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetProgramWithUnitStatus, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<byte[], bool, bool[]>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], Tuple<byte[], bool, bool[]>>)OnTargetProgramWithUnitStatusTuple, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, int, byte[], byte[], ValueTuple<byte[], bool>>))
                {
                    progProp.SetValue(target, (Func<long, int, byte[], byte[], ValueTuple<byte[], bool>>)OnTargetProgramSpanWithStatus, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, int, byte[], byte[], Tuple<byte[], bool>>))
                {
                    progProp.SetValue(target, (Func<long, int, byte[], byte[], Tuple<byte[], bool>>)OnTargetProgramSpanWithStatusTuple, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, int, byte[], byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    progProp.SetValue(target, (Func<long, int, byte[], byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetProgramSpanWithUnitStatus, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<long, byte[]>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<long, byte[]>>)OnTargetProgramWithOffset, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<long, byte[]>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], Tuple<long, byte[]>>)OnTargetProgramWithOffsetTuple, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<long, byte[], bool>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<long, byte[], bool>>)OnTargetProgramWithOffsetAndStatus, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<long, byte[], bool>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], Tuple<long, byte[], bool>>)OnTargetProgramWithOffsetAndStatusTuple, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<long, byte[], bool, bool[]>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<long, byte[], bool, bool[]>>)OnTargetProgramWithOffsetAndUnitStatus, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<long, byte[], bool, bool[]>>))
                {
                    progProp.SetValue(target, (Func<long, byte[], byte[], Tuple<long, byte[], bool, bool[]>>)OnTargetProgramWithOffsetAndUnitStatusTuple, null);
                }
                else if(progProp.PropertyType == typeof(Func<long, int, byte[], byte[], Tuple<byte[], bool, bool[]>>))
                {
                    progProp.SetValue(target, (Func<long, int, byte[], byte[], Tuple<byte[], bool, bool[]>>)OnTargetProgramSpanWithUnitStatusTuple, null);
                }
            }
            var progStatusProp = t.GetProperty("ProgramWithStatusHook", flags);
            if(progStatusProp != null && progStatusProp.CanWrite)
            {
                if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<byte[], bool>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<byte[], bool>>)OnTargetProgramWithStatus, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<long, byte[], bool>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<long, byte[], bool>>)OnTargetProgramWithOffsetAndStatus, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<long, byte[], bool>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], Tuple<long, byte[], bool>>)OnTargetProgramWithOffsetAndStatusTuple, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<long, byte[], bool, bool[]>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<long, byte[], bool, bool[]>>)OnTargetProgramWithOffsetAndUnitStatus, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<long, byte[], bool, bool[]>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], Tuple<long, byte[], bool, bool[]>>)OnTargetProgramWithOffsetAndUnitStatusTuple, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<byte[], bool>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], Tuple<byte[], bool>>)OnTargetProgramWithStatusTuple, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetProgramWithUnitStatus, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, byte[], byte[], Tuple<byte[], bool, bool[]>>))
                {
                    progStatusProp.SetValue(target, (Func<long, byte[], byte[], Tuple<byte[], bool, bool[]>>)OnTargetProgramWithUnitStatusTuple, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, int, byte[], byte[], ValueTuple<byte[], bool>>))
                {
                    progStatusProp.SetValue(target, (Func<long, int, byte[], byte[], ValueTuple<byte[], bool>>)OnTargetProgramSpanWithStatus, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, int, byte[], byte[], Tuple<byte[], bool>>))
                {
                    progStatusProp.SetValue(target, (Func<long, int, byte[], byte[], Tuple<byte[], bool>>)OnTargetProgramSpanWithStatusTuple, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, int, byte[], byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    progStatusProp.SetValue(target, (Func<long, int, byte[], byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetProgramSpanWithUnitStatus, null);
                }
                else if(progStatusProp.PropertyType == typeof(Func<long, int, byte[], byte[], Tuple<byte[], bool, bool[]>>))
                {
                    progStatusProp.SetValue(target, (Func<long, int, byte[], byte[], Tuple<byte[], bool, bool[]>>)OnTargetProgramSpanWithUnitStatusTuple, null);
                }
            }
            var progSpanProp = t.GetProperty("ProgramSpanHook", flags);
            if(progSpanProp != null && progSpanProp.CanWrite)
            {
                if(progSpanProp.PropertyType == typeof(Func<long, int, byte[], byte[], byte[]>))
                {
                    progSpanProp.SetValue(target, (Func<long, int, byte[], byte[], byte[]>)OnTargetProgramSpan, null);
                }
                else if(progSpanProp.PropertyType == typeof(Func<long, int, byte[], byte[], ValueTuple<byte[], bool>>))
                {
                    progSpanProp.SetValue(target, (Func<long, int, byte[], byte[], ValueTuple<byte[], bool>>)OnTargetProgramSpanWithStatus, null);
                }
                else if(progSpanProp.PropertyType == typeof(Func<long, int, byte[], byte[], Tuple<byte[], bool>>))
                {
                    progSpanProp.SetValue(target, (Func<long, int, byte[], byte[], Tuple<byte[], bool>>)OnTargetProgramSpanWithStatusTuple, null);
                }
                else if(progSpanProp.PropertyType == typeof(Func<long, int, byte[], byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    progSpanProp.SetValue(target, (Func<long, int, byte[], byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetProgramSpanWithUnitStatus, null);
                }
                else if(progSpanProp.PropertyType == typeof(Func<long, int, byte[], byte[], Tuple<byte[], bool, bool[]>>))
                {
                    progSpanProp.SetValue(target, (Func<long, int, byte[], byte[], Tuple<byte[], bool, bool[]>>)OnTargetProgramSpanWithUnitStatusTuple, null);
                }
            }
            var progEvt = t.GetEvent("WordProgrammed", flags);
            if(progEvt != null && progEvt.EventHandlerType == typeof(Action<long, byte[], byte[]>))
            {
                progEvt.AddEventHandler(target, (Action<long, byte[], byte[]>)OnTargetWordProgrammed);
            }

            // Erase hook property or CLR event.
            var eraseProp = t.GetProperty("EraseHook", flags);
            if(eraseProp != null && eraseProp.CanWrite)
            {
                if(eraseProp.PropertyType == typeof(Func<long, int, byte[], byte[]>))
                {
                    eraseProp.SetValue(target, (Func<long, int, byte[], byte[]>)OnTargetErase, null);
                }
                else if(eraseProp.PropertyType == typeof(Func<long, int, byte[], ValueTuple<byte[], bool>>))
                {
                    eraseProp.SetValue(target, (Func<long, int, byte[], ValueTuple<byte[], bool>>)OnTargetEraseWithStatus, null);
                }
                else if(eraseProp.PropertyType == typeof(Func<long, int, byte[], Tuple<byte[], bool>>))
                {
                    eraseProp.SetValue(target, (Func<long, int, byte[], Tuple<byte[], bool>>)OnTargetEraseWithStatusTuple, null);
                }
                else if(eraseProp.PropertyType == typeof(Func<long, int, byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    eraseProp.SetValue(target, (Func<long, int, byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetEraseWithUnitStatus, null);
                }
                else if(eraseProp.PropertyType == typeof(Func<long, int, byte[], Tuple<byte[], bool, bool[]>>))
                {
                    eraseProp.SetValue(target, (Func<long, int, byte[], Tuple<byte[], bool, bool[]>>)OnTargetEraseWithUnitStatusTuple, null);
                }
            }
            var eraseStatusProp = t.GetProperty("EraseWithStatusHook", flags);
            if(eraseStatusProp != null && eraseStatusProp.CanWrite)
            {
                if(eraseStatusProp.PropertyType == typeof(Func<long, int, byte[], ValueTuple<byte[], bool>>))
                {
                    eraseStatusProp.SetValue(target, (Func<long, int, byte[], ValueTuple<byte[], bool>>)OnTargetEraseWithStatus, null);
                }
                else if(eraseStatusProp.PropertyType == typeof(Func<long, int, byte[], Tuple<byte[], bool>>))
                {
                    eraseStatusProp.SetValue(target, (Func<long, int, byte[], Tuple<byte[], bool>>)OnTargetEraseWithStatusTuple, null);
                }
                else if(eraseStatusProp.PropertyType == typeof(Func<long, int, byte[], ValueTuple<byte[], bool, bool[]>>))
                {
                    eraseStatusProp.SetValue(target, (Func<long, int, byte[], ValueTuple<byte[], bool, bool[]>>)OnTargetEraseWithUnitStatus, null);
                }
                else if(eraseStatusProp.PropertyType == typeof(Func<long, int, byte[], Tuple<byte[], bool, bool[]>>))
                {
                    eraseStatusProp.SetValue(target, (Func<long, int, byte[], Tuple<byte[], bool, bool[]>>)OnTargetEraseWithUnitStatusTuple, null);
                }
            }
            var eraseEvt = t.GetEvent("BlockErased", flags);
            if(eraseEvt != null && eraseEvt.EventHandlerType == typeof(Action<long, int, byte[]>))
            {
                eraseEvt.AddEventHandler(target, (Action<long, int, byte[]>)OnTargetBlockErased);
            }
        }

        private void UnbindTargetHooks(IPeripheral target)
        {
            var t = target.GetType();
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;

            var readProp = t.GetProperty("ReadHook", flags);
            if(readProp != null && readProp.CanWrite)
            {
                readProp.SetValue(target, null, null);
            }
            var readEvt = t.GetEvent("MemoryRead", flags);
            if(readEvt != null)
            {
                if(readEvt.EventHandlerType == typeof(Action<long, int, bool>))
                {
                    readEvt.RemoveEventHandler(target, (Action<long, int, bool>)OnTargetRead);
                }
                else if(readEvt.EventHandlerType == typeof(Action<long, int>))
                {
                    readEvt.RemoveEventHandler(target, (Action<long, int>)OnTargetRead2);
                }
            }

            var uncProp = t.GetProperty("UncorrectableReadHook", flags)
                ?? t.GetProperty("IsWordUncorrectableHook", flags);
            if(uncProp != null && uncProp.CanWrite)
            {
                uncProp.SetValue(target, null, null);
            }
            var queryUncProp = t.GetProperty("QueryUncorrectableReadHook", flags);
            if(queryUncProp != null && queryUncProp.CanWrite)
            {
                queryUncProp.SetValue(target, null, null);
            }

            var interruptedProp = t.GetProperty("OperationInterruptedHook", flags);
            if(interruptedProp != null && interruptedProp.CanWrite)
            {
                interruptedProp.SetValue(target, null, null);
            }

            var progProp = t.GetProperty("ProgramHook", flags);
            if(progProp != null && progProp.CanWrite)
            {
                progProp.SetValue(target, null, null);
            }
            var progStatusProp = t.GetProperty("ProgramWithStatusHook", flags);
            if(progStatusProp != null && progStatusProp.CanWrite)
            {
                progStatusProp.SetValue(target, null, null);
            }
            var progSpanProp = t.GetProperty("ProgramSpanHook", flags);
            if(progSpanProp != null && progSpanProp.CanWrite)
            {
                progSpanProp.SetValue(target, null, null);
            }
            var progEvt = t.GetEvent("WordProgrammed", flags);
            if(progEvt != null && progEvt.EventHandlerType == typeof(Action<long, byte[], byte[]>))
            {
                progEvt.RemoveEventHandler(target, (Action<long, byte[], byte[]>)OnTargetWordProgrammed);
            }

            var eraseProp = t.GetProperty("EraseHook", flags);
            if(eraseProp != null && eraseProp.CanWrite)
            {
                eraseProp.SetValue(target, null, null);
            }
            var eraseStatusProp = t.GetProperty("EraseWithStatusHook", flags);
            if(eraseStatusProp != null && eraseStatusProp.CanWrite)
            {
                eraseStatusProp.SetValue(target, null, null);
            }
            var eraseEvt = t.GetEvent("BlockErased", flags);
            if(eraseEvt != null && eraseEvt.EventHandlerType == typeof(Action<long, int, byte[]>))
            {
                eraseEvt.RemoveEventHandler(target, (Action<long, int, byte[]>)OnTargetBlockErased);
            }
        }

        private byte[] ReadBackingRaw(long offset, int count)
        {
            EnsureBackingDelegates();
            if(rawReadDelegate == null || count <= 0)
            {
                return new byte[0];
            }
            var prev = inHostBackingAccess;
            inHostBackingAccess = true;
            try
            {
                return rawReadDelegate(offset, count);
            }
            finally
            {
                inHostBackingAccess = prev;
            }
        }

        private void WriteBackingRaw(long offset, byte[] data, int startingIndex, int count)
        {
            EnsureBackingDelegates();
            if(rawWriteDelegate == null || data == null || count <= 0)
            {
                return;
            }
            var prev = inHostBackingAccess;
            inHostBackingAccess = true;
            try
            {
                rawWriteDelegate(offset, data, startingIndex, count);
            }
            finally
            {
                inHostBackingAccess = prev;
            }
        }

        // -------------------------------------------------------------------
        // Tracking boundary hooks, CPU helpers, evidence & snapshot helpers
        // -------------------------------------------------------------------

        private void OnTrackingStart(ICpuSupportingGdb cpu, ulong address)
        {
            RemoveStartHook();
            trackingStartAddress = 0;
            trackingStarted = true;
            ResetCampaignObservability();
            CaptureTrackingBaseState();
            UpdateTrackingBoundaryHooks();
        }

        private void OnTrackingStop(ICpuSupportingGdb cpu, ulong address)
        {
            if(trackingStopHit)
            {
                return;
            }
            trackingStopHit = true;
            trackingStopWrites = TotalWordWrites;
            trackingStopErases = TotalPageErases;
            RemoveStopHook();
        }

        private void UpdateTrackingBoundaryHooks()
        {
            if(!machine.IsRegistered(this))
            {
                return;
            }
            var bus = machine.GetSystemBus(this);
            if(bus == null)
            {
                return;
            }
            foreach(var cpu in bus.GetCPUs().OfType<ICPUWithHooks>())
            {
                if(trackingStartAddress != 0 && !trackingStarted && !startHookInstalled)
                {
                    cpu.AddHook(trackingStartAddress, (CpuAddressHook)OnTrackingStart);
                    startHookInstalled = true;
                }
                if(trackingStopAddress != 0 && !trackingStopHit && !stopHookInstalled)
                {
                    cpu.AddHook(trackingStopAddress, (CpuAddressHook)OnTrackingStop);
                    stopHookInstalled = true;
                }
            }
        }

        private void RemoveStartHook()
        {
            if(!startHookInstalled || !machine.IsRegistered(this))
            {
                startHookInstalled = false;
                return;
            }
            var bus = machine.GetSystemBus(this);
            if(bus != null)
            {
                foreach(var cpu in bus.GetCPUs().OfType<ICPUWithHooks>())
                {
                    cpu.RemoveHook(trackingStartAddress, (CpuAddressHook)OnTrackingStart);
                }
            }
            startHookInstalled = false;
        }

        private void RemoveStopHook()
        {
            if(!stopHookInstalled || !machine.IsRegistered(this))
            {
                stopHookInstalled = false;
                return;
            }
            var bus = machine.GetSystemBus(this);
            if(bus != null)
            {
                foreach(var cpu in bus.GetCPUs().OfType<ICPUWithHooks>())
                {
                    cpu.RemoveHook(trackingStopAddress, (CpuAddressHook)OnTrackingStop);
                }
            }
            stopHookInstalled = false;
        }

        private bool TryGetActiveCpu(out ICPU cpu, out ulong pc, bool readPc = true)
        {
            cpu = null;
            pc = 0UL;
            if(machine == null)
            {
                return false;
            }
            var bus = cachedSystemBus;
            if(bus == null)
            {
                if(!machine.IsRegistered(this))
                {
                    return false;
                }
                bus = machine.GetSystemBus(this);
                cachedSystemBus = bus;
            }
            if(bus != null && bus.TryGetCurrentCPU(out cpu) && cpu != null)
            {
                if(readPc)
                {
                    pc = cpu.PC.RawValue;
                }
                return true;
            }
            return false;
        }

        private ulong CurrentCpuPc()
        {
            ICPU cpu;
            ulong pc;
            return TryGetActiveCpu(out cpu, out pc) ? pc : 0UL;
        }

        private string CaptureCpuCallContext(ulong overridePc = 0)
        {
            return FaultTracker.CaptureCpuCallContext(
                machine, this, ref cachedStackStart, ref cachedStackEnd, overridePc);
        }

        private void CaptureFaultEvidence(ulong index, long unitOffset, byte[] intended,
                                          byte[] preProgram, byte[] postFault,
                                          long writeOffset, byte[] patchedWriteBytes)
        {
            lastFaultWriteIndex = index;
            lastFaultEraseIndex = 0;
            lastFaultOffset = unitOffset;
            lastFaultProgramAddress = ProgramAddressBase + (ulong)unitOffset;
            lastFaultProgramWidth = ProgramUnitSize;
            lastFaultIntendedBytes = CloneBytes(intended);
            lastFaultPreProgramBytes = CloneBytes(preProgram);
            lastFaultPostFaultBytes = CloneBytes(postFault);
            var snapshot = BuildPatchedSnapshot(writeOffset, patchedWriteBytes);
            if(snapshot != null && unitOffset >= 0 && unitOffset + postFault.Length <= snapshot.Length)
            {
                Array.Copy(postFault, 0, snapshot, checked((int)unitOffset), postFault.Length);
            }
            faultMemorySnapshot = snapshot;
            faultUncorrectableWords.Clear();
            faultUncorrectableWords.AddRange(uncorrectableWords);
        }

        private byte[] BuildPatchedSnapshot(long patchOffset, byte[] patchBytes)
        {
            var size = Size;
            if(targetPeripheral == null || size <= 0 || size > int.MaxValue)
            {
                return null;
            }
            var snapshot = ReadBackingRaw(0, checked((int)size));
            if(snapshot != null && patchBytes != null && patchOffset >= 0
               && patchOffset + patchBytes.Length <= snapshot.Length)
            {
                Array.Copy(patchBytes, 0, snapshot, checked((int)patchOffset), patchBytes.Length);
            }
            return snapshot;
        }

        private void CaptureTrackingBaseState()
        {
            var size = Size;
            if(targetPeripheral == null || size <= 0 || size > int.MaxValue)
            {
                TrackingBaseSnapshotClear();
                return;
            }
            trackingBaseSnapshot = ReadBackingRaw(0, checked((int)size));
            trackingBaseUncorrectableWords.Clear();
            trackingBaseUncorrectableWords.AddRange(uncorrectableWords);
        }

        private void ResetCampaignObservability()
        {
            ClearPendingCutHook();
            cutGeneration++;
            deferredHaltPending = false;
            lastOperationInterrupted = false;
            lastOperationRewrittenUnits = new bool[0];
            lastOperationEffectiveOffset = 0;
            lastOperationEffectiveBytes = null;
            lastOperationSubUnitExpanded = false;
            subUnitOuterSyncWarnings = 0;
            TotalWordWrites = 0;
            TotalPageErases = 0;
            FaultFired = false;
            EraseFaultFired = false;
            LastFaultInjected = false;
            FaultEverFired = false;
            DriverErrorFired = false;
            LastFaultAddress = 0;
            LastFaultPC = 0;
            LastFaultCallContext = null;
            readCpuLookupCount = 0;
            writeTrace.Clear();
            writeCallContexts.Clear();
            eraseTrace.Clear();
            eraseCallContexts.Clear();
            programTrace.Clear();
            ClearFaultEvidence();
        }

        private void ClearFaultEvidence()
        {
            lastFaultWriteIndex = 0;
            lastFaultEraseIndex = 0;
            lastFaultProgramAddress = 0;
            lastFaultOffset = -1;
            lastFaultProgramWidth = 0;
            lastFaultIntendedBytes = null;
            lastFaultPreProgramBytes = null;
            lastFaultPostFaultBytes = null;
            faultMemorySnapshot = null;
            lastFaultMarkedUncorrectable = false;
            faultUncorrectableWords.Clear();
        }

        private void MarkWordUncorrectableInternal(long unitOffset)
        {
            if(uncorrectableWords.Add(AlignDown(unitOffset, ProgramUnitSize)))
            {
                SyncUncorrectableHookBinding();
                SyncReadHookBinding();
            }
        }

        private void ClearUncorrectableRange(long offset, int count)
        {
            if(uncorrectableWords.Count == 0 || count <= 0 || offset < 0)
            {
                return;
            }
            var firstUnit = AlignDown(offset, ProgramUnitSize);
            var lastUnit = AlignDown(offset + count - 1, ProgramUnitSize);
            var removedAny = false;
            for(var unit = firstUnit; unit <= lastUnit; unit += ProgramUnitSize)
            {
                if(uncorrectableWords.Remove(unit))
                {
                    removedAny = true;
                }
            }
            if(removedAny && uncorrectableWords.Count == 0)
            {
                SyncUncorrectableHookBinding();
                SyncReadHookBinding();
            }
        }

        private void RecordUncorrectableRead(long wordOffset, long accessOffset, int width, ulong pc)
        {
            var wordBusAddr = ProgramAddressBase + (ulong)wordOffset;
            var accessBusAddr = ProgramAddressBase + (ulong)accessOffset;
            uncorrectableReadCount++;
            lastUncorrectableReadWordAddress = wordBusAddr;
            lastUncorrectableReadAddress = accessBusAddr;
            lastUncorrectableReadPC = pc;
            if(uncorrectableReads.Count < 256)
            {
                uncorrectableReads.Add(new UncorrectableReadEntry(
                    uncorrectableReadCount, wordOffset, wordBusAddr, accessBusAddr, width, pc));
            }
        }

        public NVIC ResolveNvicForCpu(CortexM cortexM)
        {
            if(cortexM == null || machine == null)
            {
                return null;
            }
            var allNvics = machine.GetPeripheralsOfType<NVIC>().ToList();
            foreach(var candidate in allNvics)
            {
                if(candidate == null || candidate.IRQ == null || candidate.IRQ.Endpoints == null)
                {
                    continue;
                }
                foreach(var endpoint in candidate.IRQ.Endpoints)
                {
                    if(endpoint != null && ReferenceEquals(endpoint.Receiver, cortexM))
                    {
                        return candidate;
                    }
                }
            }
            var nvicField = typeof(CortexM).GetField(
                "nvic", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
            if(nvicField != null)
            {
                var attached = nvicField.GetValue(cortexM) as NVIC;
                if(attached != null)
                {
                    return attached;
                }
            }
            return allNvics.Count == 1 ? allNvics[0] : null;
        }

        private void RaiseBusError(ICPU cpu)
        {
            if(cpu == null || machine == null)
            {
                return;
            }
            if(ThrowBusAccessException)
            {
                throw new BusAccessException(BusAccessError.GenericError);
            }
            var cortexM = cpu as CortexM;
            if(cortexM != null)
            {
                var nvic = ResolveNvicForCpu(cortexM);
                if(nvic != null)
                {
                    var model = (cortexM.Model ?? string.Empty).ToLowerInvariant();
                    var isArmv6M = model.Contains("m0");
                    int exceptionNumber = 3; // HardFault
                    if(!isArmv6M)
                    {
                        cortexM.FaultStatus |= 0x00000200u;
                        var shcsr = nvic.ReadDoubleWord(0xD24);
                        if((shcsr & (1u << 17)) != 0
                           && cortexM.PRIMASK.RawValue == 0
                           && cortexM.FAULTMASK.RawValue == 0)
                        {
                            exceptionNumber = 5; // BusFault
                        }
                    }
                    nvic.SetPendingIRQ(exceptionNumber);
                    cortexM.RaiseException(5);
                    return;
                }
                cortexM.RaiseException(4);
                return;
            }
            var tcpu = cpu as TranslationCPU;
            if(tcpu != null)
            {
                tcpu.RaiseException(4);
            }
        }

        private bool TryResolveAddress(long address, out long offset)
        {
            var baseAddr = FlashBaseAddress;
            var size = Size;
            if(address >= baseAddr && address < baseAddr + size)
            {
                offset = address - baseAddr;
                return true;
            }
            offset = 0;
            return false;
        }

        private bool TryResolveBusAddress(ulong busAddress, out long offset)
        {
            var baseAddr = ProgramAddressBase;
            if(busAddress >= baseAddr && busAddress < baseAddr + (ulong)Size)
            {
                offset = checked((long)(busAddress - baseAddr));
                return true;
            }
            return TryResolveAddress(checked((long)busAddress), out offset);
        }

        private bool ValidRange(long offset, int count)
        {
            return targetPeripheral != null && offset >= 0 && count >= 0
                && offset <= Size - count;
        }

        private uint EffectiveMramTornWordSeed()
        {
            return MramTornWordSeed != 0 ? MramTornWordSeed : CorruptionSeed;
        }

        private byte[] MakeErasedBuffer(int length)
        {
            var buf = new byte[length];
            if(EraseFill != 0)
            {
                for(var i = 0; i < length; i++)
                {
                    buf[i] = EraseFill;
                }
            }
            return buf;
        }

        private string FormatWordOffsets(IEnumerable<long> offsets)
        {
            var sorted = new List<long>(offsets);
            if(sorted.Count == 0)
            {
                return string.Empty;
            }
            sorted.Sort();
            var result = new StringBuilder(sorted.Count * 24);
            foreach(var unitOffset in sorted)
            {
                result.Append(unitOffset);
                result.Append(':');
                result.Append("0x");
                result.Append((ProgramAddressBase + (ulong)unitOffset).ToString("X8"));
                result.Append('\n');
            }
            return result.ToString();
        }

        private static long AlignDown(long value, int alignment)
        {
            return value & ~(alignment - 1L);
        }

        private static ulong LowValue(byte[] data)
        {
            ulong result = 0;
            var count = Math.Min(data.Length, sizeof(ulong));
            for(var index = 0; index < count; index++)
            {
                result |= (ulong)data[index] << (index * 8);
            }
            return result;
        }

        private static byte[] CloneBytes(byte[] source)
        {
            if(source == null)
            {
                return null;
            }
            var result = new byte[source.Length];
            Array.Copy(source, result, source.Length);
            return result;
        }

        private static bool[] CloneBools(bool[] source)
        {
            if(source == null || source.Length == 0)
            {
                return new bool[0];
            }
            var result = new bool[source.Length];
            Array.Copy(source, result, source.Length);
            return result;
        }

        private static bool[] MakeUnitFlags(int count, bool value)
        {
            if(count <= 0)
            {
                return new bool[0];
            }
            var flags = new bool[count];
            if(value)
            {
                for(var index = 0; index < count; index++)
                {
                    flags[index] = true;
                }
            }
            return flags;
        }

        private int ComputeUnitCount(long offset, int length)
        {
            if(length <= 0)
            {
                return 0;
            }
            var firstUnit = AlignDown(offset, ProgramUnitSize);
            var lastUnit = AlignDown(offset + length - 1, ProgramUnitSize);
            return checked((int)(((lastUnit - firstUnit) / ProgramUnitSize) + 1));
        }

        private void MarkUnitsInByteRange(bool[] unitFlags, long firstUnit, long rangeStart, int rangeLength)
        {
            if(unitFlags == null || unitFlags.Length == 0 || rangeLength <= 0)
            {
                return;
            }
            var startUnit = AlignDown(rangeStart, ProgramUnitSize);
            var endUnit = AlignDown(rangeStart + rangeLength - 1, ProgramUnitSize);
            for(var unit = startUnit; unit <= endUnit; unit += ProgramUnitSize)
            {
                var index = (unit - firstUnit) / ProgramUnitSize;
                if(index >= 0 && index < unitFlags.Length)
                {
                    unitFlags[index] = true;
                }
            }
        }

        private static bool BytesEqual(byte[] a, byte[] b)
        {
            if(ReferenceEquals(a, b))
            {
                return true;
            }
            if(a == null || b == null || a.Length != b.Length)
            {
                return false;
            }
            for(var i = 0; i < a.Length; i++)
            {
                if(a[i] != b[i])
                {
                    return false;
                }
            }
            return true;
        }

        private static void AppendHex(StringBuilder builder, byte[] data)
        {
            foreach(var value in data)
            {
                builder.Append(value.ToString("x2"));
            }
        }

        private readonly IMachine machine;
        private IPeripheral targetPeripheral;
        private bool hooksBound;
        private bool readHookBound;
        private bool uncorrectableHookBound;
        private bool targetHandlesUncorrectableExplicitly;
        private string observedRangesSpec;
        [Transient]
        private bool backingDelegatesBound;
        [Transient]
        private Func<long, int, byte[]> rawReadDelegate;
        [Transient]
        private Action<long, byte[], int, int> rawWriteDelegate;
        [Transient]
        private Func<long> targetSizeGetter;
        [Transient]
        private Action<bool> readHookToggler;
        [Transient]
        private Action<bool> uncorrectableHookToggler;
        [Transient]
        private Action<string> observedRangesMirror;
        [Transient]
        private IBusController cachedSystemBus;
        [Transient]
        private bool inHostBackingAccess;
        private ulong readCpuLookupCount;

        private long flashSize = 0x1000;
        private bool flashSizeExplicit;
        private int programUnitSize = 16;
        private ulong programAddressBase;
        private ulong faultAtWordWrite = ulong.MaxValue;
        private ulong faultAtPageErase = ulong.MaxValue;
        private int writeFaultMode;
        private string mramTornWordMode = "half";
        private ulong cutGeneration;
        private ulong deferredHaltCount;
        private bool deferredHaltPending;
        private bool lastOperationInterrupted;
        private bool[] lastOperationRewrittenUnits = new bool[0];
        private long lastOperationEffectiveOffset;
        private byte[] lastOperationEffectiveBytes;
        private bool lastOperationSubUnitExpanded;
        private int subUnitOuterSyncWarnings;
        [Transient]
        private TranslationCPU pendingCutHookCpu;
        [Transient]
        private CpuAddressHook pendingCutHook;
        [Transient]
        private ulong pendingCutHookPc;

        private ulong cachedStackStart;
        private ulong cachedStackEnd;
        private ulong configuredTrackingStartAddress;
        private ulong trackingStartAddress;
        private bool trackingStarted = true;
        private bool startHookInstalled;
        private ulong trackingStopAddress;
        private bool trackingStopHit;
        private ulong trackingStopWrites;
        private ulong trackingStopErases;
        private bool stopHookInstalled;

        private readonly List<WriteTraceEntry> writeTrace = new List<WriteTraceEntry>();
        private readonly List<EraseTraceEntry> eraseTrace = new List<EraseTraceEntry>();
        private readonly List<ProgramTraceEntry> programTrace = new List<ProgramTraceEntry>();
        private readonly Dictionary<ulong, string> writeCallContexts = new Dictionary<ulong, string>();
        private readonly Dictionary<ulong, string> eraseCallContexts = new Dictionary<ulong, string>();
        private readonly HashSet<long> uncorrectableWords = new HashSet<long>();
        private readonly List<UncorrectableReadEntry> uncorrectableReads = new List<UncorrectableReadEntry>();
        private readonly List<long> faultUncorrectableWords = new List<long>();
        private readonly List<long> trackingBaseUncorrectableWords = new List<long>();

        private ulong lastFaultWriteIndex;
        private ulong lastFaultEraseIndex;
        private ulong lastFaultProgramAddress;
        private long lastFaultOffset = -1;
        private int lastFaultProgramWidth;
        private byte[] lastFaultIntendedBytes;
        private byte[] lastFaultPreProgramBytes;
        private byte[] lastFaultPostFaultBytes;
        private byte[] faultMemorySnapshot;
        private bool lastFaultMarkedUncorrectable;
        private byte[] trackingBaseSnapshot;
        private ulong uncorrectableReadCount;
        private ulong lastUncorrectableReadWordAddress;
        private ulong lastUncorrectableReadAddress;
        private ulong lastUncorrectableReadPC;

        private sealed class UncorrectableReadEntry
        {
            public UncorrectableReadEntry(ulong index, long wordOffset, ulong wordBusAddress,
                                          ulong accessBusAddress, int width, ulong pc)
            {
                Index = index;
                WordOffset = wordOffset;
                WordBusAddress = wordBusAddress;
                AccessBusAddress = accessBusAddress;
                Width = width;
                PC = pc;
            }
            public readonly ulong Index;
            public readonly long WordOffset;
            public readonly ulong WordBusAddress;
            public readonly ulong AccessBusAddress;
            public readonly int Width;
            public readonly ulong PC;
        }

        private sealed class WriteTraceEntry
        {
            public WriteTraceEntry(ulong index, long offset, ulong value, int width, ulong pc = 0)
            {
                Index = index;
                Offset = offset;
                Value = value;
                Width = width;
                PC = pc;
            }
            public readonly ulong Index;
            public readonly long Offset;
            public readonly ulong Value;
            public readonly int Width;
            public readonly ulong PC;
        }

        private sealed class EraseTraceEntry
        {
            public EraseTraceEntry(ulong index, long offset, ulong writesAt, int eraseSize, ulong pc = 0)
            {
                Index = index;
                Offset = offset;
                WritesAt = writesAt;
                EraseSize = eraseSize;
                PC = pc;
            }
            public readonly ulong Index;
            public readonly long Offset;
            public readonly ulong WritesAt;
            public readonly int EraseSize;
            public readonly ulong PC;
        }

        public sealed class ProgramTraceRecord
        {
            public ProgramTraceRecord(ulong index, long offset, int width,
                                      byte[] intended, byte[] preProgram,
                                      byte[] postProgram, bool faulted,
                                      ulong pc, string callContext)
            {
                Index = index;
                Offset = offset;
                Width = width;
                Intended = intended;
                PreProgram = preProgram;
                PostProgram = postProgram;
                Faulted = faulted;
                PC = pc;
                CallContext = callContext;
            }
            public readonly ulong Index;
            public readonly long Offset;
            public readonly int Width;
            public readonly byte[] Intended;
            public readonly byte[] PreProgram;
            public readonly byte[] PostProgram;
            public readonly bool Faulted;
            public readonly ulong PC;
            public readonly string CallContext;
        }

        private sealed class ProgramTraceEntry
        {
            public ProgramTraceEntry(ulong index, long offset, int width,
                                     byte[] intended, byte[] preProgram,
                                     byte[] postProgram, bool faulted, ulong pc = 0)
            {
                Index = index;
                Offset = offset;
                Width = width;
                Intended = intended;
                PreProgram = preProgram;
                PostProgram = postProgram;
                Faulted = faulted;
                PC = pc;
            }
            public readonly ulong Index;
            public readonly long Offset;
            public readonly int Width;
            public readonly byte[] Intended;
            public readonly byte[] PreProgram;
            public readonly byte[] PostProgram;
            public readonly bool Faulted;
            public readonly ulong PC;
        }
    }
}
