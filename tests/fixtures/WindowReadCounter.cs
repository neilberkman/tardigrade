// Copyright (c) 2026
// SPDX-License-Identifier: Apache-2.0

using Antmicro.Renode.Peripherals;

namespace Antmicro.Renode.Peripherals.Memory
{
    // Test memory decorator: CPU accesses keep using the real mapped memory.
    // Only the controller's bulk reads pass through this counter.
    public sealed class WindowReadCounter : IMemory
    {
        public WindowReadCounter(IMemory target) { this.target = target; }
        public long Size => target.Size;
        public long FullReads { get; private set; }
        public byte ReadByte(long offset) => target.ReadByte(offset);
        public ushort ReadWord(long offset) => target.ReadWord(offset);
        public uint ReadDoubleWord(long offset) => target.ReadDoubleWord(offset);
        public ulong ReadQuadWord(long offset) => target.ReadQuadWord(offset);
        public void WriteByte(long offset, byte value) => target.WriteByte(offset, value);
        public void WriteWord(long offset, ushort value) => target.WriteWord(offset, value);
        public void WriteDoubleWord(long offset, uint value) => target.WriteDoubleWord(offset, value);
        public void WriteQuadWord(long offset, ulong value) => target.WriteQuadWord(offset, value);
        public byte[] ReadBytes(long offset, int count, IPeripheral context = null)
        {
            if(offset == 0 && count == Size) FullReads++;
            return target.ReadBytes(offset, count, context);
        }
        public void WriteBytes(long offset, byte[] data, int index, int count, IPeripheral context = null)
            => target.WriteBytes(offset, data, index, count, context);
        public void Reset() { }
        private readonly IMemory target;
    }
}
