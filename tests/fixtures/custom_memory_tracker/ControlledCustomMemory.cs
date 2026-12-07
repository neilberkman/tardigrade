// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Standalone custom memory + controller fixture with ZERO compile-time
// dependency on Tardigrade. Exposes status-carrying ProgramWithStatusHook /
// EraseWithStatusHook and OperationInterruptedHook for testing Item 166.

using System;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Memory
{
    public sealed class ControlledCustomMemory : IExecutableIO, IBytePeripheral,
                                                 IWordPeripheral, IDoubleWordPeripheral,
                                                 IKnownSize
    {
        public ControlledCustomMemory(long size, byte eraseFill = 0xFF)
        {
            Size = size;
            EraseFill = eraseFill;
            backing = new byte[size];
            for(var i = 0; i < backing.Length; i++) backing[i] = eraseFill;
        }

        public long Size { get; }
        public byte EraseFill { get; }

        public Action<long, int, bool> ReadHook { get; set; }
        public Func<long, int, bool> UncorrectableReadHook { get; set; }
        public Func<long, byte[], byte[], ValueTuple<byte[], bool>> ProgramWithStatusHook { get; set; }
        public Func<long, int, byte[], ValueTuple<byte[], bool>> EraseWithStatusHook { get; set; }
        public Func<bool> OperationInterruptedHook { get; set; }

        public bool LastCompleted { get; private set; }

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

        public void WriteByte(long offset, byte value) => ProgramBytes(offset, new[] { value });
        public void WriteWord(long offset, ushort value) => ProgramBytes(offset, new[]
        {
            (byte)(value & 0xFF), (byte)((value >> 8) & 0xFF),
        });
        public void WriteDoubleWord(long offset, uint value) => ProgramWord(offset, value);

        public void WriteQuadWord(long offset, ulong value)
        {
            var buf = new byte[8];
            for(var i = 0; i < 8; i++) buf[i] = (byte)((value >> (8 * i)) & 0xFF);
            ProgramBytes(offset, buf);
        }

        public void WriteBytes(long offset, byte[] data, int startingIndex, int count, IPeripheral context = null)
        {
            if(context == null) { RawWriteBytes(offset, data, startingIndex, count); return; }
            var intended = new byte[count];
            Array.Copy(data, startingIndex, intended, 0, count);
            ProgramBytes(offset, intended);
        }

        public bool ProgramWord(long offset, uint value)
        {
            return ProgramBytes(offset, new[]
            {
                (byte)(value & 0xFF),
                (byte)((value >> 8) & 0xFF),
                (byte)((value >> 16) & 0xFF),
                (byte)((value >> 24) & 0xFF),
            });
        }

        public bool ProgramBytes(long offset, byte[] intended)
        {
            var pre = RawReadBytes(offset, intended.Length);
            byte[] effective;
            bool completed;
            if(ProgramWithStatusHook != null)
            {
                var res = ProgramWithStatusHook(offset, pre, intended);
                effective = res.Item1;
                completed = res.Item2;
            }
            else
            {
                effective = intended;
                completed = OperationInterruptedHook == null || !OperationInterruptedHook();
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
            if(EraseWithStatusHook != null)
            {
                var res = EraseWithStatusHook(offset, length, pre);
                effective = res.Item1;
                completed = res.Item2;
            }
            else
            {
                effective = new byte[length];
                for(var i = 0; i < length; i++) effective[i] = EraseFill;
                completed = OperationInterruptedHook == null || !OperationInterruptedHook();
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

    public sealed class ControlledNvmController : IDoubleWordPeripheral, IKnownSize
    {
        public ControlledNvmController(ControlledCustomMemory memory)
        {
            this.memory = memory;
        }

        public long Size => 0x100;
        public uint Status => status;
        public uint DoneCount { get; private set; }

        public uint ReadDoubleWord(long offset)
        {
            switch(offset)
            {
                case 0x04: return targetOffset;
                case 0x08: return dataWord;
                case 0x0C: return status;
                default: return 0;
            }
        }

        public void WriteDoubleWord(long offset, uint value)
        {
            switch(offset)
            {
                case 0x04:
                    targetOffset = value;
                    break;
                case 0x08:
                    dataWord = value;
                    break;
                case 0x0C:
                    status &= ~value;
                    break;
                case 0x00:
                    ExecuteCommand(value);
                    break;
            }
        }

        private void ExecuteCommand(uint cmd)
        {
            status = 0;
            bool completed = false;
            switch(cmd)
            {
                case 1: // ProgramWord (4 bytes)
                    completed = memory.ProgramWord(targetOffset, dataWord);
                    break;
                case 2: // EraseWord (4 bytes)
                    completed = memory.EraseSpan(targetOffset, 4);
                    break;
                case 3: // EraseSector (256 bytes)
                    completed = memory.EraseSpan(targetOffset, 256);
                    break;
                case 4: // EraseChip (full memory)
                    completed = memory.EraseSpan(0, (int)memory.Size);
                    break;
            }
            if(completed)
            {
                status |= 0x1u; // DONE
                DoneCount++;
            }
        }

        public void Reset()
        {
            targetOffset = 0;
            dataWord = 0;
            status = 0;
            DoneCount = 0;
        }

        private readonly ControlledCustomMemory memory;
        private uint targetOffset;
        private uint dataWord;
        private uint status;
    }
}
