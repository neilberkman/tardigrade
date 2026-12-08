// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Standalone custom memory fixtures with ZERO compile-time dependency on
// Tardigrade for testing Item 177:
//   - UnitStatusCustomMemory: 3-tuple (effectiveBytes, completed, rewrittenUnits)
//     hooks managing local per-unit ECC marks on 16-byte program units.
//   - LegacyTupleCustomMemory: backward-compatible 2-tuple Tuple<byte[], bool>
//     ProgramHook and EraseHook.

using System;
using System.Collections.Generic;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Memory
{
    public sealed class UnitStatusCustomMemory : IBytePeripheral, IDoubleWordPeripheral, IKnownSize
    {
        public UnitStatusCustomMemory(long size, int unitSize = 16, byte eraseFill = 0xFF)
        {
            Size = size;
            UnitSize = unitSize;
            EraseFill = eraseFill;
            backing = new byte[size];
            for(var i = 0; i < backing.Length; i++) backing[i] = eraseFill;
        }

        public long Size { get; }
        public int UnitSize { get; }
        public byte EraseFill { get; }

        public Func<long, byte[], byte[], ValueTuple<byte[], bool, bool[]>> ProgramHook { get; set; }
        public Func<long, byte[], byte[], Tuple<byte[], bool, bool[]>> ProgramWithStatusHook { get; set; }
        public Func<long, int, byte[], ValueTuple<byte[], bool, bool[]>> EraseHook { get; set; }
        public Func<long, int, byte[], Tuple<byte[], bool, bool[]>> EraseWithStatusHook { get; set; }

        public byte[] LastEffectiveBytes { get; private set; }
        public bool LastCompleted { get; private set; }
        public bool[] LastRewrittenUnits { get; private set; } = new bool[0];
        public int LocalEccCount => localEccMarks.Count;

        public void MarkLocalEcc(long offset)
        {
            localEccMarks.Add(AlignDown(offset));
        }

        public bool HasLocalEcc(long offset)
        {
            return localEccMarks.Contains(AlignDown(offset));
        }

        public void ClearLocalEccMarks()
        {
            localEccMarks.Clear();
        }

        public byte[] RawReadBytes(long offset, int count)
        {
            var result = new byte[count];
            Array.Copy(backing, (int)offset, result, 0, count);
            return result;
        }

        public void RawWriteBytes(long offset, byte[] data, int startingIndex, int count)
            => Array.Copy(data, startingIndex, backing, (int)offset, count);

        public byte ReadByte(long offset) => backing[offset];

        public uint ReadDoubleWord(long offset)
            => (uint)(backing[offset] | (backing[offset + 1] << 8)
                | (backing[offset + 2] << 16) | (backing[offset + 3] << 24));

        public void WriteByte(long offset, byte value) => ProgramBytes(offset, new[] { value });

        public void WriteDoubleWord(long offset, uint value) => ProgramBytes(offset, new[]
        {
            (byte)(value & 0xFF),
            (byte)((value >> 8) & 0xFF),
            (byte)((value >> 16) & 0xFF),
            (byte)((value >> 24) & 0xFF),
        });

        public void FillRaw(long offset, int length, byte value)
        {
            for(var i = 0; i < length; i++)
            {
                backing[offset + i] = value;
            }
        }

        public bool ProgramRepeatedByte(long offset, int length, byte value, bool useTupleHook = false)
        {
            var intended = new byte[length];
            for(var i = 0; i < length; i++) intended[i] = value;
            return ProgramBytes(offset, intended, useTupleHook);
        }

        public bool ProgramBytes(long offset, byte[] intended, bool useTupleHook = false)
        {
            var pre = RawReadBytes(offset, intended.Length);
            byte[] effective;
            bool completed;
            bool[] rewritten;
            if(useTupleHook && ProgramWithStatusHook != null)
            {
                var res = ProgramWithStatusHook(offset, pre, intended);
                effective = res.Item1;
                completed = res.Item2;
                rewritten = res.Item3 ?? new bool[0];
            }
            else if(ProgramHook != null)
            {
                var res = ProgramHook(offset, pre, intended);
                effective = res.Item1;
                completed = res.Item2;
                rewritten = res.Item3 ?? new bool[0];
            }
            else
            {
                effective = intended;
                completed = true;
                rewritten = AllTrueUnits(offset, intended.Length);
            }

            if(effective != null)
            {
                Array.Copy(effective, 0, backing, (int)offset, effective.Length);
            }
            ApplyLocalEccClears(offset, rewritten);
            LastEffectiveBytes = effective;
            LastCompleted = completed;
            LastRewrittenUnits = rewritten;
            return completed;
        }

        public bool EraseSpan(long offset, int length, bool useTupleHook = false)
        {
            var pre = RawReadBytes(offset, length);
            byte[] effective;
            bool completed;
            bool[] rewritten;
            if(useTupleHook && EraseWithStatusHook != null)
            {
                var res = EraseWithStatusHook(offset, length, pre);
                effective = res.Item1;
                completed = res.Item2;
                rewritten = res.Item3 ?? new bool[0];
            }
            else if(EraseHook != null)
            {
                var res = EraseHook(offset, length, pre);
                effective = res.Item1;
                completed = res.Item2;
                rewritten = res.Item3 ?? new bool[0];
            }
            else
            {
                effective = new byte[length];
                for(var i = 0; i < length; i++) effective[i] = EraseFill;
                completed = true;
                rewritten = AllTrueUnits(offset, length);
            }

            if(effective != null)
            {
                Array.Copy(effective, 0, backing, (int)offset, effective.Length);
            }
            ApplyLocalEccClears(offset, rewritten);
            LastEffectiveBytes = effective;
            LastCompleted = completed;
            LastRewrittenUnits = rewritten;
            return completed;
        }

        public string FormatLastRewrittenUnits()
        {
            if(LastRewrittenUnits == null || LastRewrittenUnits.Length == 0)
            {
                return "";
            }
            var parts = new string[LastRewrittenUnits.Length];
            for(var i = 0; i < LastRewrittenUnits.Length; i++)
            {
                parts[i] = LastRewrittenUnits[i] ? "true" : "false";
            }
            return string.Join(",", parts);
        }

        public void Reset()
        {
            LastEffectiveBytes = null;
            LastCompleted = false;
            LastRewrittenUnits = new bool[0];
        }

        private long AlignDown(long offset)
        {
            return (offset / UnitSize) * UnitSize;
        }

        private bool[] AllTrueUnits(long offset, int length)
        {
            var first = AlignDown(offset);
            var last = AlignDown(offset + length - 1);
            var count = checked((int)(((last - first) / UnitSize) + 1));
            var flags = new bool[count];
            for(var i = 0; i < count; i++) flags[i] = true;
            return flags;
        }

        private void ApplyLocalEccClears(long offset, bool[] rewritten)
        {
            if(rewritten == null || rewritten.Length == 0)
            {
                return;
            }
            var first = AlignDown(offset);
            for(var i = 0; i < rewritten.Length; i++)
            {
                if(rewritten[i])
                {
                    localEccMarks.Remove(first + (long)i * UnitSize);
                }
            }
        }

        private readonly byte[] backing;
        private readonly HashSet<long> localEccMarks = new HashSet<long>();
    }

    public sealed class LegacyTupleCustomMemory : IBytePeripheral, IDoubleWordPeripheral, IKnownSize
    {
        public LegacyTupleCustomMemory(long size, byte eraseFill = 0xFF)
        {
            Size = size;
            EraseFill = eraseFill;
            backing = new byte[size];
            for(var i = 0; i < backing.Length; i++) backing[i] = eraseFill;
        }

        public long Size { get; }
        public byte EraseFill { get; }

        public Func<long, byte[], byte[], Tuple<byte[], bool>> ProgramHook { get; set; }
        public Func<long, int, byte[], Tuple<byte[], bool>> EraseHook { get; set; }

        public bool LastCompleted { get; private set; }

        public byte[] RawReadBytes(long offset, int count)
        {
            var result = new byte[count];
            Array.Copy(backing, (int)offset, result, 0, count);
            return result;
        }

        public void RawWriteBytes(long offset, byte[] data, int startingIndex, int count)
            => Array.Copy(data, startingIndex, backing, (int)offset, count);

        public byte ReadByte(long offset) => backing[offset];

        public uint ReadDoubleWord(long offset)
            => (uint)(backing[offset] | (backing[offset + 1] << 8)
                | (backing[offset + 2] << 16) | (backing[offset + 3] << 24));

        public void WriteByte(long offset, byte value) => ProgramBytes(offset, new[] { value });

        public void WriteDoubleWord(long offset, uint value) => ProgramBytes(offset, new[]
        {
            (byte)(value & 0xFF),
            (byte)((value >> 8) & 0xFF),
            (byte)((value >> 16) & 0xFF),
            (byte)((value >> 24) & 0xFF),
        });

        public bool ProgramBytes(long offset, byte[] intended)
        {
            var pre = RawReadBytes(offset, intended.Length);
            byte[] effective;
            bool completed;
            if(ProgramHook != null)
            {
                var res = ProgramHook(offset, pre, intended);
                effective = res.Item1;
                completed = res.Item2;
            }
            else
            {
                effective = intended;
                completed = true;
            }
            if(effective != null)
            {
                Array.Copy(effective, 0, backing, (int)offset, effective.Length);
            }
            LastCompleted = completed;
            return completed;
        }

        public bool EraseSpan(long offset, int length)
        {
            var pre = RawReadBytes(offset, length);
            byte[] effective;
            bool completed;
            if(EraseHook != null)
            {
                var res = EraseHook(offset, length, pre);
                effective = res.Item1;
                completed = res.Item2;
            }
            else
            {
                effective = new byte[length];
                for(var i = 0; i < length; i++) effective[i] = EraseFill;
                completed = true;
            }
            if(effective != null)
            {
                Array.Copy(effective, 0, backing, (int)offset, effective.Length);
            }
            LastCompleted = completed;
            return completed;
        }

        public void Reset()
        {
            LastCompleted = false;
        }

        private readonly byte[] backing;
    }
}
