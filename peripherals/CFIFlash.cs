// CFI (Common Flash Interface) NOR Flash peripheral for Renode
// Implements CFI Query protocol + read/write/erase + tardigrade write tracking
//
// Used for: barebox vexpress, U-Boot CFI flash testing
// Reference: JEDEC JESD68.01, Intel CFI spec

using System;
using System.Collections.Generic;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.CPU;
using Antmicro.Renode.Peripherals.Memory;
using Antmicro.Renode.Peripherals.Miscellaneous;

namespace Antmicro.Renode.Peripherals.Tardigrade
{
    [AllowedTranslations(AllowedTranslation.ByteToDoubleWord | AllowedTranslation.WordToDoubleWord)]
    public class CFIFlash : IDoubleWordPeripheral, IBytePeripheral, IWordPeripheral,
                            IQuadWordPeripheral, IMemory, IKnownSize
    {
        public CFIFlash() : this(0x04000000)
        {
        }

        public CFIFlash(int size)
        {
            timer = new FlashOperationTimer(this);
            this.size = (long)size;
            flash = new byte[size];
            // Initialize to erased state (all 0xFF)
            for (int i = 0; i < size; i++)
                flash[i] = 0xFF;

            sectorSize = 0x20000; // 128KB sectors (default for 64MB flash)
            mode = FlashMode.ReadArray;
            totalWrites = 0;
            totalErases = 0;

            // Build CFI query response table
            BuildCFITable();
        }

        public long Size => size;

        public FlashWear Wear { get; } = new FlashWear();
        public FlashTiming OperationTiming { get; set; }

        private byte wearStatus;
        private byte Status => timer.Busy ? (byte)0 : (byte)(0x80 | wearStatus);

        public FlashTimingCalibration TimingCalibration => timer.Calibration;
        private readonly FlashOperationTimer timer;

        // --- Tardigrade write tracking ---
        public int TotalWrites => totalWrites;
        public ulong TotalWordWrites
        {
            get { return (ulong)totalWrites; }
            set { totalWrites = checked((int)value); }
        }
        public ulong TotalPageErases
        {
            get { return (ulong)totalErases; }
            set { totalErases = checked((int)value); }
        }
        public bool FaultFired { get; set; }
        public bool EraseFaultFired { get; set; }
        public int FaultAtWrite { get; set; } = -1;
        public ulong FaultAtWordWrite
        {
            get { return FaultAtWrite < 0 ? ulong.MaxValue : (ulong)FaultAtWrite + 1UL; }
            set { FaultAtWrite = value == ulong.MaxValue ? -1 : checked((int)value - 1); }
        }
        public ulong FaultAtPageErase { get; set; } = ulong.MaxValue;
        public int WriteFaultMode { get; set; } = 0;
        public int EraseFaultMode { get; set; } = 0;
        public bool WriteTraceEnabled { get; set; }
        public bool DebugTrace { get; set; }
        public bool EraseTraceEnabled { get; set; }
        public int CorruptionSeed { get; set; }
        public string TornWordMode { get; set; } = "fixed";
        public uint TornWordSeed { get; set; }
        public bool FaultEverFired { get; set; }
        public bool DriverErrorFired { get; set; }
        public bool AnyFaultFired => FaultEverFired;
        public bool FaultRequiresImmediateStop => EraseFaultFired || (FaultFired && WriteFaultMode == 0);
        public uint LastFaultAddress { get; set; }
        public ulong LastFaultPC { get; set; }
        public byte[] FaultFlashSnapshot { get; set; }
        public IMemory Flash => this;
        public long FlashBaseAddress { get; set; }
        public long FlashSize => size;
        public int PageSize => checked((int)sectorSize);
        public int ProgramUnitSize => 4;
        public byte EraseFill => 0xFF;
        public bool PerWriteAccurate => true;
        public int WriteTraceCount => writeTrace.Count;
        public int EraseTraceCount => eraseTrace.Count;
        public int DiffLookahead { get; set; }
        public bool SkipShadowScan { get; set; }
        public bool PassthroughMode { get; set; }
        public void InvalidateShadow() { }

        private readonly List<string> writeTrace = new List<string>();
        private readonly List<string> eraseTrace = new List<string>();

        public string WriteTraceToString()
        {
            return string.Join("\n", writeTrace);
        }

        public string EraseTraceToString()
        {
            return string.Join("\n", eraseTrace);
        }

        public void WriteTraceClear()
        {
            writeTrace.Clear();
        }

        // WordProgram is the only traced programming operation.  New rows
        // include the explicit four-byte width; the legacy width remains
        // declared so archived three-column traces can still be replayed.
        public bool WriteTraceWidthExplicit => true;
        public int LegacyWriteTraceWidth => 4;

        public void EraseTraceClear()
        {
            eraseTrace.Clear();
        }

        public ulong ReadQuadWord(long offset)
        {
            var low = ReadDoubleWord(offset);
            var high = ReadDoubleWord(offset + 4);
            return low | ((ulong)high << 32);
        }

        public void WriteQuadWord(long offset, ulong value)
        {
            WriteDoubleWord(offset, (uint)value);
            WriteDoubleWord(offset + 4, (uint)(value >> 32));
        }

        public PersistentReadObserver ReadObserver => readObserver;
        private readonly PersistentReadObserver readObserver = new PersistentReadObserver();
        public PersistentReadSetTracker ReadSetTracker => readSetTracker;
        private readonly PersistentReadSetTracker readSetTracker = new PersistentReadSetTracker();

        public void BeginReadSetTracking(ICPU cpu = null)
        {
            readSetTracker.Begin(size);
        }

        public void StopReadSetTracking(ICPU cpu = null)
        {
            readSetTracker.Stop();
        }

        public void BeginFirstReadObservation(ICPU cpu = null)
        {
            IMachine owner = null;
            try
            {
                owner = this.GetMachine();
            }
            catch
            {
                owner = null;
            }
            readObserver.Begin(owner);
            readObserver.CaptureStartInstructions(cpu);
            if(cpu != null)
            {
                PersistentReadObserver.TryRecordXipAtPc(readObserver, cpu, FlashBaseAddress, size);
            }
        }

        public void StopFirstReadObservation()
        {
            readObserver.Stop();
        }

        private void ObserveCpuRead(long offset, int width)
        {
            var wantFirstRead = readObserver.Enabled && !readObserver.Observed;
            var wantReadSet = readSetTracker.Enabled && readSetTracker.Complete;
            if(!wantFirstRead && !wantReadSet)
            {
                return;
            }
            IMachine owner = null;
            try
            {
                owner = this.GetMachine();
            }
            catch
            {
                return;
            }
            if(owner == null)
            {
                return;
            }
            ICPU cpu;
            var bus = owner.GetSystemBus(this);
            if(bus == null || !bus.TryGetCurrentCPU(out cpu) || cpu == null)
            {
                return;
            }
            if(wantReadSet)
            {
                readSetTracker.RecordRead(offset, width);
            }
            if(wantFirstRead)
            {
                ulong pc = 0;
                try
                {
                    pc = cpu.PC.RawValue;
                }
                catch
                {
                }
                var busAddr = (ulong)(FlashBaseAddress + offset);
                readObserver.Record(offset, busAddr, width, pc, "read", cpu);
            }
        }

        public byte[] ReadBytes(long offset, int count, IPeripheral context = null)
        {
            if (offset < 0 || count < 0 || offset > size - count)
                return new byte[0];
            var result = new byte[count];
            Array.Copy(flash, offset, result, 0, count);
            return result;
        }

        public byte[] ReadBytes(long offset, int count)
        {
            return ReadBytes(offset, count, null);
        }

        public void WriteBytes(long offset, byte[] array)
        {
            WriteBytes(offset, array, 0, array == null ? 0 : array.Length, null);
        }

        public void WriteBytes(long offset, byte[] array, int startingIndex, int count,
                               IPeripheral context = null)
        {
            if (array == null || offset < 0 || count < 0 || offset > size - count ||
                startingIndex < 0 || startingIndex > array.Length - count)
                return;
            Array.Copy(array, startingIndex, flash, offset, count);
            if(WriteTraceEnabled && count > 0)
            {
                var owner = this.GetMachine();
                if(owner.GetSystemBus(this).TryGetCurrentCPU(out var cpu) && cpu != null)
                {
                    for(var done = 0; done < count;)
                    {
                        var width = 1;
                        while(width < 8 && width * 2 <= count - done) width *= 2;
                        ulong stored = 0;
                        for(var i = 0; i < width; i++) stored |= (ulong)array[startingIndex + done + i] << (8 * i);
                        writeTrace.Add(string.Format("store:{0}:{1}:{2}:{3}:{4}:{5}",
                            totalWrites, totalErases, offset + done, stored, width, cpu.PC.RawValue));
                        done += width;
                    }
                }
            }
        }

        // --- IDoubleWordPeripheral ---
        public uint ReadDoubleWord(long offset)
        {
            if (mode == FlashMode.CFIQuery)
            {
                return ReadCFI(offset);
            }
            if (mode == FlashMode.ReadStatus)
            {
                if (DebugTrace)
                    this.Log(LogLevel.Warning, "CFIFlash: READ_STATUS off=0x{0:X} => 0x{1:X2}", offset, Status);
                return Status;
            }
            if (mode == FlashMode.ReadID)
            {
                uint idVal = ReadIDWord(offset);
                if (DebugTrace)
                    this.Log(LogLevel.Warning, "CFIFlash: READ_ID off=0x{0:X} => 0x{1:X8}", offset, idVal);
                return idVal;
            }
            // Normal read from flash
            if (offset >= 0 && offset + 3 < size)
            {
                ObserveCpuRead(offset, 4);
                uint val = (uint)(flash[offset] | (flash[offset + 1] << 8) |
                              (flash[offset + 2] << 16) | (flash[offset + 3] << 24));
                if (DebugTrace && offset >= 0x400000 && offset < 0x500000)
                    this.Log(LogLevel.Warning, "CFIFlash: READ off=0x{0:X} => 0x{1:X8} mode={2}", offset, val, mode);
                return val;
            }
            return 0xFFFFFFFF;
        }

        public void WriteDoubleWord(long offset, uint value)
        {
            HandleCommand(offset, value);
        }

        // --- IBytePeripheral ---
        public byte ReadByte(long offset)
        {
            if (mode == FlashMode.CFIQuery)
            {
                return (byte)(ReadCFI(offset) & 0xFF);
            }
            if (mode == FlashMode.ReadStatus)
            {
                if (DebugTrace)
                    this.Log(LogLevel.Warning, "CFIFlash: READBYTE_STATUS off=0x{0:X} => 0x{1:X2}", offset, Status);
                return Status;
            }
            if (mode == FlashMode.ReadID)
            {
                byte idVal = (byte)(ReadIDWord(offset) & 0xFF);
                if (DebugTrace)
                    this.Log(LogLevel.Warning, "CFIFlash: READBYTE_ID off=0x{0:X} => 0x{1:X2}", offset, idVal);
                return idVal;
            }
            if (offset >= 0 && offset < size)
            {
                ObserveCpuRead(offset, 1);
                return flash[offset];
            }
            return 0xFF;
        }

        public void WriteByte(long offset, byte value)
        {
            HandleCommand(offset, (uint)value);
        }

        // --- IWordPeripheral ---
        public ushort ReadWord(long offset)
        {
            if (mode == FlashMode.CFIQuery)
            {
                return (ushort)(ReadCFI(offset) & 0xFFFF);
            }
            if (mode == FlashMode.ReadStatus)
            {
                return Status;
            }
            if (mode == FlashMode.ReadID)
            {
                return (ushort)(ReadIDWord(offset) & 0xFFFF);
            }
            if (offset >= 0 && offset + 1 < size)
            {
                ObserveCpuRead(offset, 2);
                return (ushort)(flash[offset] | (flash[offset + 1] << 8));
            }
            return 0xFFFF;
        }

        public void WriteWord(long offset, ushort value)
        {
            HandleCommand(offset, (uint)value);
        }

        public void Reset()
        {
            timer.Reset();
            wearStatus = 0;
            mode = FlashMode.ReadArray;
            totalWrites = 0;
            totalErases = 0;
            FaultFired = false;
            EraseFaultFired = false;
            DriverErrorFired = false;
            FaultEverFired = false;
            LastFaultAddress = 0;
            LastFaultPC = 0;
            FaultFlashSnapshot = null;
            writeTrace.Clear();
            eraseTrace.Clear();
        }

        // --- Command handling ---
        private void HandleCommand(long offset, uint value)
        {
            if (DebugTrace)
            {
                this.Log(LogLevel.Warning, "CFIFlash: WRITE off=0x{0:X} val=0x{1:X8} mode={2}", offset, value, mode);
            }

            if(AnyFaultFired && FaultRequiresImmediateStop)
            {
                return;
            }

            // A status read is always available while the write state machine runs.
            if(timer.Busy)
            {
                mode = FlashMode.ReadStatus;
                return;
            }

            // In WordProgram mode, the next write is DATA, not a command.
            // Must handle before the command switch or data bytes that
            // coincidentally match command codes (0xFF, 0x40, 0x20, etc.)
            // get misinterpreted as commands.
            if (mode == FlashMode.WordProgram)
            {
                ulong pc = Wear.FailureEnabled ? FlashWear.IssuingPc(this) : 0UL;
                if(OperationTiming == FlashTiming.Off
                    || (FaultAtWrite >= 0 && totalWrites == FaultAtWrite && !FaultEverFired && WriteFaultMode == 0))
                {
                    ProgramWord(offset, value, pc);
                }
                else
                {
                    timer.Start(OperationTiming == FlashTiming.Maximum ? 630UL : 210UL,
                        () => { ProgramWord(offset, value, pc); });
                }
                mode = FlashMode.ReadStatus;
                return;
            }

            byte cmd = (byte)(value & 0xFF);

            switch (cmd)
            {
                case 0xFF: // Read Array
                    mode = FlashMode.ReadArray;
                    break;
                case 0x98: // CFI Query
                    mode = FlashMode.CFIQuery;
                    break;
                case 0x70: // Read Status Register
                    mode = FlashMode.ReadStatus;
                    break;
                case 0x90: // Read ID / Block Lock Status
                    mode = FlashMode.ReadID;
                    break;
                case 0x50: // Clear Status Register
                    wearStatus = 0;
                    mode = FlashMode.ReadArray;
                    break;
                case 0x40: // Word Program Setup
                case 0x10: // Alternate Word Program Setup
                    mode = FlashMode.WordProgram;
                    break;
                case 0x20: // Block Erase Setup
                    mode = FlashMode.BlockEraseSetup;
                    break;
                case 0xD0: // Block Erase Confirm (after 0x20)
                    if (mode == FlashMode.BlockEraseSetup)
                    {
                        EraseSector(offset);
                        mode = FlashMode.ReadStatus;
                    }
                    break;
            }
        }

        private void ProgramWord(long offset, uint value, ulong pc)
        {
            if(Wear.FailureEnabled && Wear.RejectProgram(offset, 4, pc))
            {
                wearStatus |= 1 << 4;
                return;
            }
            // Check fault injection
            if (FaultAtWrite >= 0 && totalWrites == FaultAtWrite && !FaultEverFired)
            {
                FaultFired = true;
                FaultEverFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + offset);
                this.Log(LogLevel.Info, "CFIFlash: Fault injected at write #{0}, offset=0x{1:X}", totalWrites, offset);

                if (WriteFaultMode == 0) // power_loss: don't write, halt
                {
                    if (offset >= 0 && offset + 3 < size)
                    {
                        ulong previous = (uint)(flash[offset]
                            | (flash[offset + 1] << 8)
                            | (flash[offset + 2] << 16)
                            | (flash[offset + 3] << 24));
                        var torn = FaultTracker.BuildFlashTornProgramValue(
                            previous, value, 4, 0xFF, TornWordMode,
                            TornWordSeed, (ulong)(totalWrites + 1), offset);
                        for (var byteIndex = 0; byteIndex < 4; byteIndex++)
                            flash[offset + byteIndex] = (byte)(torn >> (byteIndex * 8));
                    }
                    totalWrites++;
                    FaultFlashSnapshot = (byte[])flash.Clone();
                    return;
                }
                // Other fault modes: write with corruption (handled by caller)
            }

            // NOR flash: can only clear bits (AND with existing data)
            if (offset >= 0 && offset + 3 < size)
            {
                if (readSetTracker.Enabled && readSetTracker.Complete)
                {
                    readSetTracker.RecordWrite(offset, 4, true);
                }
                flash[offset] &= (byte)(value & 0xFF);
                flash[offset + 1] &= (byte)((value >> 8) & 0xFF);
                flash[offset + 2] &= (byte)((value >> 16) & 0xFF);
                flash[offset + 3] &= (byte)((value >> 24) & 0xFF);
            }

            if (WriteTraceEnabled)
            {
                writeTrace.Add(string.Format("{0},{1},{2},4", totalWrites + 1, offset, value));
            }

            totalWrites++;
        }

        public void EraseSector(long offset)
        {
            if(timer.Busy || (AnyFaultFired && FaultRequiresImmediateStop))
            {
                return;
            }
            var erasePc = Wear.Enabled ? FlashWear.IssuingPc(this) : 0UL;
            if(OperationTiming == FlashTiming.Off
                || ((ulong)(totalErases + 1) == FaultAtPageErase && !FaultEverFired))
            {
                CompleteErase(offset, erasePc);
                return;
            }
            timer.Start(OperationTiming == FlashTiming.Maximum ? 5000000UL : 1000000UL,
                () => { CompleteErase(offset, erasePc); });
        }

        private void CompleteErase(long offset, ulong erasePc)
        {
            long sectorStart = (offset / sectorSize) * sectorSize;
            int length = (int)Math.Min(sectorSize, size - sectorStart);
            bool worn = Wear.RecordErase(sectorStart, length, erasePc);

            // Check erase fault injection
            if ((ulong)(totalErases + 1) == FaultAtPageErase && !FaultEverFired)
            {
                EraseFaultFired = true;
                FaultEverFired = true;
                LastFaultAddress = (uint)(FlashBaseAddress + sectorStart);
                this.Log(LogLevel.Info, "CFIFlash: Erase fault at erase #{0}, sector=0x{1:X}", totalErases, sectorStart);
                var mode = (TornWordMode ?? "fixed").Trim().ToLowerInvariant();
                var spanSize = (int)Math.Min(sectorSize, size - sectorStart);
                if (mode == "programmed" || mode == "erased")
                {
                    for (var index = 0; index < spanSize; index++)
                        flash[sectorStart + index] = 0xFF;
                }
                else if (mode == "partial_bits")
                {
                    var previous = new byte[spanSize];
                    Array.Copy(flash, sectorStart, previous, 0, spanSize);
                    var torn = FaultTracker.BuildFlashTornEraseSpan(
                        previous, sectorStart, 0xFF, 4, mode,
                        TornWordSeed, (ulong)(totalErases + 1));
                    Array.Copy(torn, 0, flash, sectorStart, torn.Length);
                }
                totalErases++;
                FaultFlashSnapshot = (byte[])flash.Clone();
                return;
            }

            if(worn)
            {
                if (readSetTracker.Enabled && readSetTracker.Complete)
                {
                    readSetTracker.RecordWrite(sectorStart, length, false);
                }
                var data = Wear.ErasedBytes(sectorStart, length, 0xFF);
                Array.Copy(data, 0, flash, sectorStart, length);
                wearStatus |= 1 << 5;
            }
            else
            {
                if (readSetTracker.Enabled && readSetTracker.Complete)
                {
                    readSetTracker.RecordWrite(sectorStart, length, false);
                }
                for (long i = sectorStart; i < sectorStart + sectorSize && i < size; i++)
                    flash[i] = 0xFF;
            }

            if (EraseTraceEnabled)
            {
                eraseTrace.Add(string.Format("{0},{1},{2},{3}", totalErases, sectorStart, totalWrites, sectorSize));
            }

            totalErases++;
        }

        // --- Read ID / Block Lock Status ---
        private uint ReadIDWord(long offset)
        {
            // Intel CFI Read ID mode (command 0x90)
            // Byte offset within sector (portwidth=4):
            //   0: Manufacturer ID (Intel = 0x0089)
            //   4: Device ID
            //   8: Block lock config (bit 0: 0=unlocked, 1=locked)
            long localOffset = offset % sectorSize;
            long wordIndex = localOffset / 4; // portwidth = 4
            switch (wordIndex)
            {
                case 0: return 0x0089; // Manufacturer: Intel
                case 1: return 0x0018; // Device ID
                case 2: return 0x0000; // Block lock: UNLOCKED
                default: return 0x0000;
            }
        }

        // --- CFI Query Response ---
        private uint ReadCFI(long offset)
        {
            // CFI query addresses are word-aligned: actual_offset = query_index * 2
            // But some implementations use byte addressing
            long queryIndex = offset / 2;
            if (queryIndex >= 0 && queryIndex < cfiTable.Length)
            {
                // Word program takes 210/630 us. Round the typical time up
                // to a power of two and allow four times that for the deadline.
                if(OperationTiming != FlashTiming.Off && queryIndex == 0x1F) return 8;
                if(OperationTiming != FlashTiming.Off && queryIndex == 0x23) return 2;
                return cfiTable[queryIndex];
            }
            return 0;
        }

        private void BuildCFITable()
        {
            cfiTable = new byte[0x80];

            // QRY magic at offset 0x10
            cfiTable[0x10] = (byte)'Q';
            cfiTable[0x11] = (byte)'R';
            cfiTable[0x12] = (byte)'Y';

            // Primary command set: Intel/Sharp (0x0001)
            cfiTable[0x13] = 0x01;
            cfiTable[0x14] = 0x00;

            // Primary extended table address
            cfiTable[0x15] = 0x31;
            cfiTable[0x16] = 0x00;

            // Alternate command set: none
            cfiTable[0x17] = 0x00;
            cfiTable[0x18] = 0x00;

            // Alternate extended table: none
            cfiTable[0x19] = 0x00;
            cfiTable[0x1A] = 0x00;

            // Vcc min/max
            cfiTable[0x1B] = 0x27; // 2.7V
            cfiTable[0x1C] = 0x36; // 3.6V

            // Vpp min/max
            cfiTable[0x1D] = 0x00;
            cfiTable[0x1E] = 0x00;

            // Typical timeouts
            cfiTable[0x1F] = 0x04; // Word program: 2^4 = 16 us
            cfiTable[0x20] = 0x00; // Buffer write: N/A
            cfiTable[0x21] = 0x0A; // Block erase: 2^10 = 1024 ms
            cfiTable[0x22] = 0x00; // Chip erase: N/A

            // Max timeouts (multipliers)
            cfiTable[0x23] = 0x04;
            cfiTable[0x24] = 0x00;
            cfiTable[0x25] = 0x04;
            cfiTable[0x26] = 0x00;

            // Device size: 2^N bytes
            int sizeLog = 0;
            long s = size;
            while (s > 1) { s >>= 1; sizeLog++; }
            cfiTable[0x27] = (byte)sizeLog;

            // Flash device interface: x8/x16
            cfiTable[0x28] = 0x02;
            cfiTable[0x29] = 0x00;

            // Max buffer write size: 2^N
            cfiTable[0x2A] = 0x00;
            cfiTable[0x2B] = 0x00;

            // Number of erase block regions
            cfiTable[0x2C] = 0x01;

            // Erase block region 1
            int numBlocks = (int)(size / sectorSize) - 1;
            cfiTable[0x2D] = (byte)(numBlocks & 0xFF);
            cfiTable[0x2E] = (byte)((numBlocks >> 8) & 0xFF);
            int sectorSizeDiv256 = (int)(sectorSize / 256);
            cfiTable[0x2F] = (byte)(sectorSizeDiv256 & 0xFF);
            cfiTable[0x30] = (byte)((sectorSizeDiv256 >> 8) & 0xFF);

            // Extended query table at 0x31
            cfiTable[0x31] = (byte)'P';
            cfiTable[0x32] = (byte)'R';
            cfiTable[0x33] = (byte)'I';
            cfiTable[0x34] = 0x31; // Version 1.1
            cfiTable[0x35] = 0x31;

            // Features
            cfiTable[0x36] = 0x06; // Erase suspend supported
            cfiTable[0x37] = 0x01; // Block protect bits
            cfiTable[0x38] = 0x00; // Temporary block unprotect
            cfiTable[0x39] = 0x01; // Block protect/unprotect scheme
            cfiTable[0x3A] = 0x01; // Simultaneous operations
            cfiTable[0x3B] = 0x00; // Burst mode type
            cfiTable[0x3C] = 0x00; // Page mode type
        }

        private readonly long size;
        private readonly long sectorSize;
        private byte[] flash;
        private byte[] cfiTable;
        private FlashMode mode;
        private int totalWrites;
        private int totalErases;

        private enum FlashMode
        {
            ReadArray,
            CFIQuery,
            ReadStatus,
            ReadID,
            WordProgram,
            BlockEraseSetup,
        }
    }
}
