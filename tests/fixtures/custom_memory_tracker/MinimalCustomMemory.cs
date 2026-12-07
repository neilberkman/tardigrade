// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Standalone custom memory peripheral (< 150 lines) with ZERO compile-time
// dependency on Tardigrade. Works standalone or attached to CustomMemoryFaultTracker.

using System;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Memory
{
    public sealed class MinimalCustomMemory : IExecutableIO, IBytePeripheral,
                                              IWordPeripheral, IDoubleWordPeripheral,
                                              IKnownSize
    {
        public MinimalCustomMemory(long size, byte eraseFill = 0xFF)
        {
            Size = size;
            EraseFill = eraseFill;
            backing = new byte[size];
            for(var i = 0; i < backing.Length; i++) backing[i] = eraseFill;
        }

        public long Size { get; }
        public byte EraseFill { get; }

        // Pure-System hooks bound by CustomMemoryFaultTracker during audits.
        public Action<long, int, bool> ReadHook { get; set; }
        public Func<long, int, bool> UncorrectableReadHook { get; set; }
        public Func<long, byte[], byte[], byte[]> ProgramHook { get; set; }
        public Func<long, int, byte[], byte[]> EraseHook { get; set; }

        public byte[] RawReadBytes(long offset, int count)
        {
            var result = new byte[count];
            Array.Copy(backing, (int)offset, result, 0, count);
            return result;
        }

        public void RawWriteBytes(long offset, byte[] data, int startingIndex, int count)
            => Array.Copy(data, startingIndex, backing, (int)offset, count);

        public byte ReadByte(long offset)
        {
            if(UncorrectableReadHook != null && UncorrectableReadHook(offset, 1)) return 0;
            ReadHook?.Invoke(offset, 1, false);
            return backing[offset];
        }

        public ushort ReadWord(long offset)
        {
            if(UncorrectableReadHook != null && UncorrectableReadHook(offset, 2)) return 0;
            ReadHook?.Invoke(offset, 2, false);
            return (ushort)(backing[offset] | (backing[offset + 1] << 8));
        }

        public uint ReadDoubleWord(long offset)
        {
            if(UncorrectableReadHook != null && UncorrectableReadHook(offset, 4)) return 0;
            ReadHook?.Invoke(offset, 4, false);
            return (uint)(backing[offset] | (backing[offset + 1] << 8)
                | (backing[offset + 2] << 16) | (backing[offset + 3] << 24));
        }

        public ulong ReadQuadWord(long offset)
            => (ulong)ReadDoubleWord(offset) | ((ulong)ReadDoubleWord(offset + 4) << 32);

        public byte[] ReadBytes(long offset, int count, IPeripheral context = null)
        {
            if(context != null)
            {
                if(UncorrectableReadHook != null && UncorrectableReadHook(offset, count)) return new byte[count];
                ReadHook?.Invoke(offset, count, false);
            }
            return RawReadBytes(offset, count);
        }

        public void WriteByte(long offset, byte value) => CommitProgram(offset, new[] { value });

        public void WriteWord(long offset, ushort value) => CommitProgram(offset, new[]
        {
            (byte)(value & 0xFF), (byte)((value >> 8) & 0xFF),
        });

        public void WriteDoubleWord(long offset, uint value) => CommitProgram(offset, new[]
        {
            (byte)(value & 0xFF), (byte)((value >> 8) & 0xFF),
            (byte)((value >> 16) & 0xFF), (byte)((value >> 24) & 0xFF),
        });

        public void WriteQuadWord(long offset, ulong value)
        {
            var buf = new byte[8];
            for(var i = 0; i < 8; i++) buf[i] = (byte)((value >> (8 * i)) & 0xFF);
            CommitProgram(offset, buf);
        }

        public void WriteBytes(long offset, byte[] data, int startingIndex, int count, IPeripheral context = null)
        {
            if(context == null) { RawWriteBytes(offset, data, startingIndex, count); return; }
            var intended = new byte[count];
            Array.Copy(data, startingIndex, intended, 0, count);
            CommitProgram(offset, intended);
        }

        public void EraseRange(long offset, int length, bool preCheckRead = false)
        {
            if(preCheckRead) ReadHook?.Invoke(offset, length, true);
            var pre = RawReadBytes(offset, length);
            byte[] effective;
            if(EraseHook != null)
            {
                effective = EraseHook(offset, length, pre);
                if(effective == null) return;
            }
            else
            {
                effective = new byte[length];
                for(var i = 0; i < length; i++) effective[i] = EraseFill;
            }
            Array.Copy(effective, 0, backing, (int)offset, effective.Length);
        }

        public void Reset() { }

        private void CommitProgram(long offset, byte[] intended)
        {
            var pre = RawReadBytes(offset, intended.Length);
            var effective = ProgramHook != null ? ProgramHook(offset, pre, intended) : intended;
            if(effective == null) return;
            Array.Copy(effective, 0, backing, (int)offset, effective.Length);
        }

        private readonly byte[] backing;
    }
}
