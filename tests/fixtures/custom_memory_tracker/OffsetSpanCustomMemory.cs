// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Standalone custom memory fixture exposing an offset-returning ProgramHook
// (long effectiveOffset, byte[] effectiveBytes) so sub-unit torn writes can
// commit the whole torn unit in one span.

using System;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Memory
{
    public sealed class OffsetSpanCustomMemory : IBytePeripheral, IDoubleWordPeripheral, IKnownSize
    {
        public OffsetSpanCustomMemory(long size, byte eraseFill = 0xFF)
        {
            Size = size;
            EraseFill = eraseFill;
            backing = new byte[size];
            for(var i = 0; i < backing.Length; i++) backing[i] = eraseFill;
        }

        public long Size { get; }
        public byte EraseFill { get; }
        public long LastCommittedOffset { get; private set; }
        public byte[] LastCommittedBytes { get; private set; }

        public Func<long, byte[], byte[], ValueTuple<long, byte[]>> ProgramHook { get; set; }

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

        public void WriteByte(long offset, byte value) => CommitProgram(offset, new[] { value });

        public void WriteDoubleWord(long offset, uint value) => CommitProgram(offset, new[]
        {
            (byte)(value & 0xFF), (byte)((value >> 8) & 0xFF),
            (byte)((value >> 16) & 0xFF), (byte)((value >> 24) & 0xFF),
        });

        public void ProgramBytes(long offset, byte[] intended) => CommitProgram(offset, intended);

        public void Reset() { }

        private void CommitProgram(long offset, byte[] intended)
        {
            var pre = RawReadBytes(offset, intended.Length);
            long effOffset = offset;
            byte[] effBytes = intended;
            if(ProgramHook != null)
            {
                var res = ProgramHook(offset, pre, intended);
                effOffset = res.Item1;
                effBytes = res.Item2;
                if(effBytes == null) return;
            }
            LastCommittedOffset = effOffset;
            LastCommittedBytes = new byte[effBytes.Length];
            Array.Copy(effBytes, 0, LastCommittedBytes, 0, effBytes.Length);
            Array.Copy(effBytes, 0, backing, (int)effOffset, effBytes.Length);
        }

        private readonly byte[] backing;
    }
}
