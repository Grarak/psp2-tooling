"""unwind_snapshots.py's engine where elfutils' libdw does not exist (macOS): ARM32 user stacks
unwound with the ELF's .eh_frame/.debug_frame, read here.

Same rules as arm32_cfi.py: explicitly supplied ELF files and captured bytes only, never a scan of
the stack for plausible addresses or a guess of LR. Register and CFA rules are supported; DWARF
expressions are rejected visibly, as unwind_snapshots.py's RawCfiObserver does. Registers a CIE
says nothing about follow elfutils' ARM ABI defaults: r4-r11 and LR keep their value, SP is the CFA.
"""
from bisect import bisect_right
from dataclasses import dataclass
import struct

from arm32_cfi import FormatError

VERSION = 'dwarf_cfi.py'
WORD = 0xffffffff
SP, LR, PC = 13, 14, 15

# Rules: (kind, value). CFA rules: ('reg', register, offset) or ('expression',).
SAME, UNDEFINED, OFFSET, VAL_OFFSET, REGISTER, EXPRESSION = range(6)
ABI_RULES = {**{number: (SAME, 0) for number in (*range(4, 12), LR)}, SP: (VAL_OFFSET, 0)}


class Reader:
    def __init__(self, data, at, end):
        self.data, self.at, self.end = data, at, end

    def bytes(self, size):
        if size < 0 or self.at + size > self.end:
            raise FormatError(f'CFI: truncated bytes at {self.at:#x}')
        self.at += size
        return self.data[self.at - size:self.at]

    def number(self, fmt):
        return struct.unpack('<' + fmt, self.bytes(struct.calcsize('<' + fmt)))[0]

    def uleb(self):
        value = shift = 0
        while True:
            byte = self.number('B')
            value |= (byte & 0x7f) << shift
            shift += 7
            if not byte & 0x80:
                return value

    def sleb(self):
        value = shift = 0
        while True:
            byte = self.number('B')
            value |= (byte & 0x7f) << shift
            shift += 7
            if not byte & 0x80:
                return value - (1 << shift) if byte & 0x40 else value

    def string(self):
        end = self.data.find(b'\0', self.at, self.end)
        if end < 0:
            raise FormatError(f'CFI: unterminated string at {self.at:#x}')
        return self.bytes(end + 1 - self.at)[:-1]


@dataclass(frozen=True)
class Cie:
    code_align: int
    data_align: int
    return_column: int
    encoding: int
    augmented: bool
    signal: bool
    program: tuple      # (start, end) in the section


@dataclass(frozen=True)
class Fde:
    start: int
    end: int
    cie: Cie
    program: tuple


class FrameSection:
    """One .debug_frame or .eh_frame."""

    def __init__(self, data, address, eh):
        self.data, self.address, self.eh = data, address, eh
        self.cies = {}
        self.fdes = []
        at = 0
        while at + 4 <= len(data):
            size = struct.unpack_from('<I', data, at)[0]
            if size == 0:
                if eh:
                    break       # .eh_frame's terminator
                at += 4
                continue
            if size == WORD:
                raise FormatError('CFI: 64-bit DWARF is not supported')
            body, end = at + 4, at + 4 + size
            if end > len(data) or size < 4:
                raise FormatError(f'CFI: bad entry length at {at:#x}')
            pointer = struct.unpack_from('<I', data, body)[0]
            if pointer != (0 if eh else WORD):
                self.add_fde(body - pointer if eh else pointer, Reader(data, body + 4, end))
            at = end
        self.fdes.sort(key=lambda fde: (fde.start, fde.end))
        self.starts = [fde.start for fde in self.fdes]
        self.rows = {}

    def cie(self, at):
        if at in self.cies:
            return self.cies[at]
        if not 0 <= at <= len(self.data) - 8:
            raise FormatError(f'CFI: CIE pointer {at:#x} out of range')
        size, ident = struct.unpack_from('<II', self.data, at)
        if ident != (0 if self.eh else WORD) or at + 4 + size > len(self.data):
            raise FormatError(f'CFI: no CIE at {at:#x}')
        reader = Reader(self.data, at + 8, at + 4 + size)
        version = reader.number('B')
        if version not in (1, 3, 4):
            raise FormatError(f'CFI: CIE version {version} is not supported')
        augmentation = reader.string()
        if version == 4 and (reader.number('B'), reader.number('B')) != (4, 0):
            raise FormatError('CFI: address or segment size is not ARM32')
        code_align, data_align = reader.uleb(), reader.sleb()
        column = reader.number('B') if version == 1 else reader.uleb()
        encoding, signal = 0, False
        if augmentation[:1] == b'z':
            extra = reader.uleb()
            after = reader.at + extra
            for letter in augmentation[1:]:
                if letter == ord('R'):
                    encoding = reader.number('B')
                elif letter == ord('L'):
                    reader.number('B')
                elif letter == ord('P'):
                    self.pointer(reader, reader.number('B'))
                elif letter == ord('S'):
                    signal = True
                else:
                    raise FormatError(f'CFI: augmentation {augmentation!r} is not supported')
            reader.at = after
        elif augmentation:
            raise FormatError(f'CFI: augmentation {augmentation!r} is not supported')
        cie = Cie(code_align, data_align, column, encoding, augmentation[:1] == b'z', signal,
                  (reader.at, reader.end))
        self.cies[at] = cie
        return cie

    def pointer(self, reader, encoding, relative=True):
        if encoding == 0xff:
            return 0
        place = self.address + reader.at
        formats = {0: 'I', 2: 'H', 3: 'I', 10: 'h', 11: 'i'}
        if encoding & 15 not in formats or encoding & 0x70 not in (0, 0x10):
            raise FormatError(f'CFI: pointer encoding {encoding:#x} is not supported')
        value = reader.number(formats[encoding & 15])
        return (value + (place if relative and encoding & 0x70 else 0)) & WORD

    def add_fde(self, cie_at, reader):
        cie = self.cie(cie_at)
        start = self.pointer(reader, cie.encoding)
        size = self.pointer(reader, cie.encoding, relative=False)
        if cie.augmented:
            extra = reader.uleb()
            reader.bytes(extra)
        # A discarded function's entry has address 0 or no extent.
        if size:
            self.fdes.append(Fde(start, start + size, cie, (reader.at, reader.end)))

    def find(self, address):
        at = bisect_right(self.starts, address) - 1
        if at >= 0 and address < self.fdes[at].end:
            return self.fdes[at]
        return None

    def row(self, fde, address):
        """The (CFA rule, register rules) in force at an address."""
        key = (fde.start, address)
        if key not in self.rows:
            cfa, initial, _ = self.run(fde.cie, fde.cie.program, None, dict(ABI_RULES), {},
                                       fde.start, None)
            cfa, rules, _ = self.run(fde.cie, fde.program, cfa, dict(initial), initial,
                                     fde.start, address)
            self.rows[key] = cfa, rules
        return self.rows[key]

    def run(self, cie, program, cfa, rules, initial, location, target):
        reader = Reader(self.data, *program)
        saved = []

        def restore(number):
            if number in initial:
                rules[number] = initial[number]
            else:
                rules.pop(number, None)

        def based(register=None, offset=None):
            if not cfa or cfa[0] != 'reg':
                raise FormatError('CFI: CFA change without a register rule')
            return ('reg', cfa[1] if register is None else register,
                    cfa[2] if offset is None else offset)

        while reader.at < reader.end:
            op = reader.number('B')
            low = op & 0x3f
            advance = None
            if op >> 6 == 1:
                advance = low
            elif op >> 6 == 2:
                rules[low] = (OFFSET, reader.uleb() * cie.data_align)
            elif op >> 6 == 3:
                restore(low)
            elif op == 0x00:                                # nop
                pass
            elif op == 0x01:                                # set_loc
                location_next = self.pointer(reader, cie.encoding)
                if target is not None and location_next > target:
                    break
                location = location_next
            elif op in (0x02, 0x03, 0x04):                  # advance_loc1, 2, 4
                advance = reader.number({2: 'B', 3: 'H', 4: 'I'}[op])
            elif op == 0x05:                                # offset_extended
                number = reader.uleb()
                rules[number] = (OFFSET, reader.uleb() * cie.data_align)
            elif op == 0x06:
                restore(reader.uleb())
            elif op == 0x07:
                rules[reader.uleb()] = (UNDEFINED, 0)
            elif op == 0x08:
                rules[reader.uleb()] = (SAME, 0)
            elif op == 0x09:
                number = reader.uleb()
                rules[number] = (REGISTER, reader.uleb())
            elif op == 0x0a:                                # remember_state
                saved.append((cfa, dict(rules)))
            elif op == 0x0b:                                # restore_state
                if not saved:
                    raise FormatError('CFI: restore_state without remember_state')
                cfa, rules = saved.pop()
            elif op == 0x0c:                                # def_cfa
                number = reader.uleb()
                cfa = ('reg', number, reader.uleb())
            elif op == 0x0d:
                cfa = based(register=reader.uleb())
            elif op == 0x0e:
                cfa = based(offset=reader.uleb())
            elif op == 0x0f:                                # def_cfa_expression
                reader.bytes(reader.uleb())
                cfa = ('expression',)
            elif op in (0x10, 0x16):                        # expression, val_expression
                number = reader.uleb()
                reader.bytes(reader.uleb())
                rules[number] = (EXPRESSION, 0)
            elif op == 0x11:                                # offset_extended_sf
                number = reader.uleb()
                rules[number] = (OFFSET, reader.sleb() * cie.data_align)
            elif op == 0x12:                                # def_cfa_sf
                number = reader.uleb()
                cfa = ('reg', number, reader.sleb() * cie.data_align)
            elif op == 0x13:
                cfa = based(offset=reader.sleb() * cie.data_align)
            elif op == 0x14:                                # val_offset
                number = reader.uleb()
                rules[number] = (VAL_OFFSET, reader.uleb() * cie.data_align)
            elif op == 0x15:
                number = reader.uleb()
                rules[number] = (VAL_OFFSET, reader.sleb() * cie.data_align)
            elif op == 0x2e:                                # GNU_args_size
                reader.uleb()
            else:
                raise FormatError(f'CFI: opcode {op:#x} is not supported')
            if advance is not None:
                location += advance * cie.code_align
                if target is not None and location > target:
                    break
        return cfa, rules, location


class Unwinder:
    """The part of arm32_cfi.Dwfl with a RawCfiObserver that unwind_snapshots.py uses."""

    version = VERSION

    def __init__(self, elf, mappings, max_depth=64):
        self.elf, self.mappings, self.max_depth = elf, mappings, max_depth
        # libdwfl's priority: .eh_frame before .debug_frame.
        self.sections = [FrameSection(data, address, name == '.eh_frame')
                         for name in ('.eh_frame', '.debug_frame')
                         for data, address in [elf.frame_section(name)] if data]

    def find(self, address):
        for section in self.sections:
            fde = section.find(address)
            if fde:
                return section, fde
        return None, None

    def step(self, sample, regs, address, unavailable):
        """The caller's registers, or ValueError with the reason there are none."""
        section, fde = self.find(address)
        if fde is None:
            raise ValueError('raw_cfi_missing_frame')
        if fde.cie.signal:
            raise ValueError('raw_cfi_signal_frame_unsupported')
        column = fde.cie.return_column
        if not 0 <= column < 16:
            raise ValueError('raw_cfi_unsupported_return_column')
        cfa_rule, rules = section.row(fde, address)

        def register(number):
            if not 0 <= number < 16:
                raise ValueError('raw_cfi_unsupported_register')
            if regs[number] is None:
                raise ValueError('raw_cfi_unavailable_register')
            return regs[number]

        if not cfa_rule or cfa_rule[0] != 'reg':
            raise ValueError('raw_cfi_unsupported_cfa_expression' if cfa_rule else
                             'raw_cfi_unavailable_cfa')
        cfa = register(cfa_rule[1]) + cfa_rule[2]
        if not 0 <= cfa <= WORD:
            raise ValueError('raw_cfi_cfa_overflow')

        def value(number):
            kind, operand = rules.get(number, (UNDEFINED, 0))
            if kind == SAME:
                return register(number)
            if kind == REGISTER:
                return register(operand)
            if kind == VAL_OFFSET:
                return (cfa + operand) & WORD
            if kind == EXPRESSION:
                raise ValueError('raw_cfi_unsupported_return_expression')
            if kind == UNDEFINED:
                raise ValueError('raw_cfi_undefined_return_register')
            at = cfa + operand
            offset = at - sample.regs[SP]
            if not 0 <= at <= WORD - 3 or offset < 0 or offset + 4 > len(sample.stack):
                unavailable.add(at)
                raise ValueError('raw_cfi_captured_stack_unavailable')
            return struct.unpack_from('<I', sample.stack, offset)[0]

        caller = [None] * 16
        for number in range(PC):
            if number != column:
                try:
                    caller[number] = value(number)
                except ValueError:
                    pass            # this register is unknown in the caller: only its users stop
        returned = value(column)
        caller[column] = returned
        caller[PC] = returned
        return caller, returned, column

    def unwind(self, sample):
        if sample.abi != 1 or len(sample.regs) != 16 or any(r > WORD for r in sample.regs):
            raise FormatError(f'sample {sample.index}: expected PERF_SAMPLE_REGS_ABI_32/r0-r15')
        if (sample.ip & ~1) != (sample.regs[PC] & ~1):
            raise FormatError(f'sample {sample.index}: IP disagrees with captured r15')
        if sample.regs[SP] + len(sample.stack) > 1 << 32:
            raise FormatError(f'sample {sample.index}: captured stack exceeds ARM32 address space')
        frames, unavailable, seen = [], set(), set()
        regs, raw, error = list(sample.regs), sample.regs[PC], None
        while True:
            pc = raw & ~1
            if pc == 0:
                stop = 'zero_return_pc'
                break
            activation = not frames
            address = pc - (not activation)
            if not any(m.contains(address) for m in self.mappings):
                stop = 'unverified_return_mapping'
                break
            if (pc, regs[SP]) in seen:
                stop = 'repeated_frame'
                break
            seen.add((pc, regs[SP]))
            details = dict(pc=pc, activation=activation, sp=regs[SP],
                           module=str(self.elf.path.resolve()), elf_address=address,
                           symbol=self.elf.symbol(address), raw_pc=raw)
            frames.append(details)
            try:
                regs, raw, column = self.step(sample, regs, address, unavailable)
                details.update(raw_return_pc=raw, raw_return_column=column,
                               raw_return_status='declared_cfi_verified')
            except ValueError as failure:       # FormatError too: CFI this engine cannot read
                error = details['raw_return_status'] = stop = str(failure)
            if len(frames) >= self.max_depth:
                stop = 'depth_limit'
                break
            if error:
                break
        if unavailable:
            stop = 'captured_stack_unavailable'
        return dict(sample_index=sample.index, file_offset=sample.file_offset, pid=sample.pid,
                    tid=sample.tid, time_ns=sample.time, period=sample.period,
                    stack_bytes=len(sample.stack), frames=frames, stop=stop,
                    cfi_status=-1 if error else 0, cfi_error=error,
                    unavailable_reads=sorted(unavailable), callback_stop=stop)
