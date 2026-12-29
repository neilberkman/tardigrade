"""Checked tooling writes shared by the host tests and embedded Python runner."""

import struct
import shlex


class ProvisioningError(RuntimeError):
    """A provisioning write did not produce the requested storage contents."""

    fatal_provisioning = True


def _with_alias_owners(targets):
    pending = list(targets)
    result = []
    for target in pending:
        if target is None or any(target is old or target == old for old in result):
            continue
        result.append(target)
        pending.append(getattr(target, 'AliasTarget', None))
    return result


def clear_storage_faults(backend, monitor):
    """Start provisioning with injection disarmed and previous cuts cleared.

    Do not discard the frozen snapshot, ECC marks, wear or fault provenance:
    recovery may be about to restore those. Guest execution arms injection
    separately, after provisioning has finished.
    """
    monitor.Parse('machine Pause')
    data = backend['data']
    targets = [data, getattr(data, 'Nvm', None), backend.get('controller'),
               backend.get('otp'), backend.get('i2c_proxy')]
    sentinel = 18446744073709551615
    for target in _with_alias_owners(targets):
        for name in ('FaultAtWordWrite', 'FaultAtPageErase', 'FaultAtBlow',
                     'FaultAtCommandExecution', 'FaultAtTransaction'):
            if hasattr(target, name):
                setattr(target, name, sentinel)
        for name in ('FaultEverFired', 'FaultFired', 'EraseFaultFired',
                     'LastFaultInjected', 'DriverErrorFired',
                     'CommandFaultFired', 'BlowFaultFired'):
            if hasattr(target, name):
                setattr(target, name, False)
        if hasattr(target, 'ReadFaultEnabled'):
            target.ReadFaultEnabled = False


def prepare_storage_provisioning(monitor, data_name, controller_name='', otp_name='', i2c_name=''):
    """Disarm platform-configured faults before the suite's first image load."""
    def resolve(name):
        name = str(name or '').strip()
        if name.lower() in ('', 'none'):
            return None
        return monitor.Machine[name if name.startswith('sysbus.') else 'sysbus.' + name]
    data = resolve(data_name)
    if data is None:
        raise ProvisioningError('storage provisioning requires flash_backend')
    clear_storage_faults({'data': data, 'controller': resolve(controller_name),
                          'otp': resolve(otp_name), 'i2c_proxy': resolve(i2c_name)}, monitor)


def byte_values(data):
    return bytearray(data)


def verify_bytes(label, reader, address, expected):
    """Compare every requested byte, including data outside image samples."""
    count = len(expected)
    for offset in range(0, count, 65536):
        wanted = byte_values(expected[offset:offset + 65536])
        try:
            actual = byte_values(reader(int(address) + offset, len(wanted)))
        except Exception as exc:
            raise ProvisioningError('{} readback failed at 0x{:X}: {}'.format(
                label, int(address) + offset, exc))
        if actual != wanted:
            mismatch = next((i for i in range(min(len(actual), len(wanted)))
                             if actual[i] != wanted[i]), min(len(actual), len(wanted)))
            raise ProvisioningError('{} verification failed at 0x{:X}'.format(
                label, int(address) + offset + mismatch))


def write_memory(label, memory, offset, data, *args):
    """Retain the peripheral's overload and check the whole written span."""
    memory.WriteBytes(offset, data, *args)
    start, count = (int(args[0]), int(args[1])) if len(args) >= 2 else (0, len(data))
    verify_bytes(label, memory.ReadBytes, offset, data[start:start + count])


def restore_otp(label, memory, data):
    memory.TestRestore(data)
    if byte_values(memory.TestSnapshot()) != byte_values(data):
        raise ProvisioningError('{} OTP restore verification failed'.format(label))


def monitor_path_token(path):
    # The monitor's PathToken unescapes spaces; quotes are filename characters.
    return '@' + str(path).replace(' ', '\\ ')


def _load_file(monitor, operation, path, address=None):
    # File loaders are CLR extensions registered in the monitor's scope,
    # not instance methods available to this imported module.
    command = 'sysbus {} {}'.format(operation, monitor_path_token(path))
    if address is not None:
        command += ' 0x{:X}'.format(int(address))
    if monitor.Parse(command) is False:
        raise ProvisioningError('{} failed for {}'.format(operation, path))


def verify_binary(bus, path, address):
    with open(str(path), 'rb') as stream:
        verify_bytes('image load {}'.format(path), bus.ReadBytes, address, stream.read())


def load_binary(monitor, path, address):
    _load_file(monitor, 'LoadBinary', path, address)
    verify_binary(monitor.Machine.SystemBus, path, address)


def load_elf(monitor, path):
    _load_file(monitor, 'LoadELF', path)
    verify_elf(monitor.Machine.SystemBus, path)


def verify_elf(bus, path):
    with open(str(path), 'rb') as stream:
        image = stream.read()
    if len(image) < 52 or image[:4] != b'\x7fELF':
        raise ProvisioningError('invalid ELF: {}'.format(path))
    elf_class, encoding = bytearray(image[4:6])
    if elf_class not in (1, 2) or encoding not in (1, 2) or (elf_class == 2 and len(image) < 64):
        raise ProvisioningError('invalid ELF: {}'.format(path))
    endian = '<' if encoding == 1 else '>'
    phoff = struct.unpack_from(endian + ('I' if elf_class == 1 else 'Q'),
                              image, 28 if elf_class == 1 else 32)[0]
    phsize, phcount = struct.unpack_from(endian + 'HH', image, 42 if elf_class == 1 else 54)
    for index in range(phcount):
        entry = phoff + index * phsize
        if elf_class == 1:
            kind, offset, vaddr, paddr, size = struct.unpack_from(endian + 'IIIII', image, entry)
        else:
            kind, flags, offset, vaddr, paddr, size = struct.unpack_from(endian + 'IIQQQQ', image, entry)
        if kind != 1 or not size:
            continue
        # Renode LoadELF uses physical load addresses. The runner's split
        # VMA/LMA loader verifies its additional VMA copy separately.
        verify_bytes('ELF load {}'.format(path), bus.ReadBytes, paddr,
                     image[offset:offset + size])


class ProvisioningBus(object):
    """Check storage writes made through the bus supplied to setup and hooks.

    Registers may be self-clearing or write-only. Only the declared storage
    window is checked; this proxy does not reinterpret device commands.
    """

    def __init__(self, bus, backend, label, monitor):
        self._bus = bus
        self._backend = backend
        self._label = label
        self._monitor = monitor
        self.active = lambda: True

    def _verify(self, address, data):
        if not self.active():
            return
        base = int(self._backend.get('bus_base') or 0)
        size = int(self._backend.get('bus_size') or 0)
        start = max(base, int(address))
        end = min(base + size, int(address) + len(data))
        if start < end:
            verify_bytes(self._label, self._bus.ReadBytes, start,
                         data[start - int(address):end - int(address)])

    def WriteByte(self, address, value, *args):
        self._bus.WriteByte(address, value, *args)
        self._verify(address, struct.pack('<B', int(value)))

    def WriteWord(self, address, value, *args):
        self._bus.WriteWord(address, value, *args)
        self._verify(address, struct.pack('<H', int(value)))

    def WriteDoubleWord(self, address, value, *args):
        self._bus.WriteDoubleWord(address, value, *args)
        self._verify(address, struct.pack('<I', int(value)))

    def WriteQuadWord(self, address, value, *args):
        self._bus.WriteQuadWord(address, value, *args)
        self._verify(address, struct.pack('<Q', int(value)))

    def WriteBytes(self, data, address, *args):
        self._bus.WriteBytes(data, address, *args)
        self._verify(address, data)

    def LoadBinary(self, path, address):
        _load_file(self._monitor, 'LoadBinary', path, address)
        if self.active():
            verify_binary(self._bus, path, address)

    def LoadELF(self, path):
        _load_file(self._monitor, 'LoadELF', path)
        if self.active():
            verify_elf(self._bus, path)

    def __getattr__(self, name):
        return getattr(self._bus, name)


class ScriptProvisioning(object):
    """Expose checked storage access to Python setup scripts and hooks.

    The monitor's Python scope is shared by included .resc files. Restore its
    bindings on exit and disable checks in any access object retained by a
    script's CPU callbacks: those callbacks belong to guest execution.
    """

    def __init__(self, monitor, bus, backend, label, monitor_globals=None):
        self.active = True
        self.label = label
        self._bindings = monitor_globals
        self._saved = {}
        self.bus = ProvisioningBus(bus, backend, label, monitor)
        self.bus.active = lambda: self.active
        data = backend['data']
        candidates = [data, getattr(data, 'Nvm', None), getattr(data, 'Flash', None),
                      getattr(data, 'BackingMemory', None)]
        self._owners = [owner for owner in (data, backend.get('controller')) if owner is not None]
        self._memories = [memory for memory in _with_alias_owners(candidates)
                          if memory is not None and hasattr(memory, 'ReadBytes')]
        self.monitor = _ScriptObject(monitor, self, 'monitor')
        self.machine = self.monitor.Machine

    def __enter__(self):
        if isinstance(self._bindings, dict):
            for name, value in (('monitor', self.monitor), ('bus', self.bus)):
                self._saved[name] = (name in self._bindings, self._bindings.get(name))
                self._bindings[name] = value
        return self

    def __exit__(self, *unused):
        self.active = False
        if isinstance(self._bindings, dict):
            for name, (present, value) in self._saved.items():
                if present:
                    self._bindings[name] = value
                else:
                    self._bindings.pop(name, None)


class _ScriptObject(object):
    def __init__(self, target, scope, role):
        object.__setattr__(self, '_target', target)
        object.__setattr__(self, '_scope', scope)
        object.__setattr__(self, '_role', role)

    def __getitem__(self, key):
        result = self._target[key]
        if any(result is memory or result == memory
               for memory in self._scope._memories if memory is not None):
            return _ScriptObject(result, self._scope, 'memory')
        if any(result is owner or result == owner for owner in self._scope._owners):
            return _ScriptObject(result, self._scope, 'owner')
        return result

    def __setattr__(self, name, value):
        setattr(self._target, name, value)

    def __getattr__(self, name):
        result = getattr(self._target, name)
        if name == 'Machine' and self._role == 'monitor':
            return _ScriptObject(result, self._scope, 'machine')
        if name == 'SystemBus' and self._role == 'machine':
            return self._scope.bus
        if name in ('Nvm', 'Flash', 'BackingMemory', 'AliasTarget') and self._role in ('memory', 'owner'):
            return _ScriptObject(result, self._scope, 'memory') if result is not None else None
        if name == 'Parse' and self._role == 'monitor':
            def parse(command):
                answer = result(command)
                if not self._scope.active or not str(command).lstrip().startswith('sysbus '):
                    return answer
                words = shlex.split(str(command))
                if self._scope.active and len(words) >= 4 and words[0] == 'sysbus':
                    operation = words[1]
                    if operation in ('WriteByte', 'WriteWord', 'WriteDoubleWord', 'WriteQuadWord'):
                        address, value = int(words[2], 0), int(words[3], 0)
                        fmt = {'WriteByte': '<B', 'WriteWord': '<H',
                               'WriteDoubleWord': '<I', 'WriteQuadWord': '<Q'}[operation]
                        self._scope.bus._verify(address, struct.pack(fmt, value))
                    elif operation == 'LoadBinary':
                        with open(words[2].lstrip('@'), 'rb') as stream:
                            verify_bytes(self._scope.label + ' image load', self._scope.bus.ReadBytes,
                                         int(words[3], 0), stream.read())
                if self._scope.active and len(words) >= 3 and words[:2] == ['sysbus', 'LoadELF']:
                    verify_elf(self._scope.bus, words[2].lstrip('@'))
                return answer
            return parse
        if (self._role != 'memory' or not callable(result)
                or not (name.startswith(('Write', 'Restore', 'Erase'))
                        or name in ('MarkWordUncorrectable', 'ClearUncorrectableWords'))):
            return result

        def checked(*args):
            answer = result(*args)
            if not self._scope.active:
                return answer
            label = '{} {}'.format(self._scope.label, name)
            if name == 'WriteBytes':
                offset, data = args[:2]
                start, count = (int(args[2]), int(args[3])) if len(args) >= 4 else (0, len(data))
                verify_bytes(label, self._target.ReadBytes, offset, data[start:start + count])
            elif name in ('RestoreSnapshotRaw', 'WriteSpanRaw'):
                offset, data = (0, args[0]) if name == 'RestoreSnapshotRaw' else args[:2]
                verify_bytes(label, self._target.ReadBytes, offset, data)
            elif name in ('WriteByte', 'WriteWord', 'WriteDoubleWord', 'WriteQuadWord'):
                if name == 'WriteDoubleWord' and any(
                        int(getattr(self._target, register, -1)) == int(args[0])
                        for register in ('EraseSizeRegisterOffset', 'EraseAddressRegisterOffset',
                                         'EraseWordRegisterOffset')):
                    # These offsets are device commands, not backing storage.
                    return answer
                fmt = {'WriteByte': '<B', 'WriteWord': '<H', 'WriteDoubleWord': '<I', 'WriteQuadWord': '<Q'}[name]
                verify_bytes(label, self._target.ReadBytes, args[0], struct.pack(fmt, int(args[1])))
            elif name in ('EraseSectorRaw', 'EraseSector', 'EraseWord'):
                unit = getattr(self._target, 'WordSize', getattr(self._target, 'ProgramUnitSize', None))
                if len(args) < 2 and unit is None:
                    raise ProvisioningError('{} verification requires a program unit size'.format(label))
                count = int(args[1]) if len(args) > 1 else int(unit)
                offset = (int(args[0]) // count) * count if name == 'EraseWord' else args[0]
                verify_bytes(label, self._target.ReadBytes, offset,
                             bytearray([int(self._target.EraseFill)]) * count)
            elif name == 'MarkWordUncorrectable':
                if not bool(self._target.IsWordUncorrectable(int(args[0]))):
                    raise ProvisioningError('{} verification failed at 0x{:X}'.format(label, int(args[0])))
            elif name == 'ClearUncorrectableWords':
                if str(self._target.UncorrectableWordsToString()).strip():
                    raise ProvisioningError('{} verification failed'.format(label))
            return answer
        return checked
