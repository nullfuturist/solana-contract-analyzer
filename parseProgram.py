#!/usr/bin/env python3
# parse_solana_bpf.py
# ------------------------------------------------------------
# Solana BPF disassembler – full opcodes + data comments + pointer tracking
# ------------------------------------------------------------

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import Section
import sys

# ------------------------------------------------------------------
# 1. Helpers
# ------------------------------------------------------------------
def va(offset, text_addr):
    return text_addr + offset

def is_valid_offset(offset, text_size):
    return 0 <= offset < text_size and offset % 8 == 0

def find_section_by_addr(elf, addr):
    for sec in elf.iter_sections():
        if not isinstance(sec, Section):
            continue
        start = sec['sh_addr']
        size  = sec['sh_size']
        if start <= addr < start + size:
            return sec, addr - start
    return None, None

def hexdump(data, max_bytes=64):
    if not data:
        return "# <empty>"
    lines = []
    for i in range(0, min(len(data), max_bytes), 16):
        chunk = data[i:i+16]
        hexpart = ' '.join(f'{b:02x}' for b in chunk)
        ascpart = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"{hexpart.ljust(47)}  {ascpart}")
    return "# " + "\n# ".join(lines)

# ------------------------------------------------------------------
# 2. Instruction parser
# ------------------------------------------------------------------
def parse_bpf_instruction(data, offset):
    if offset + 8 > len(data):
        return None
    instr = int.from_bytes(data[offset:offset+8], "little")
    opcode = instr & 0xFF
    dst    = (instr >> 8)  & 0xF
    src    = (instr >> 12) & 0xF
    off    = (instr >> 16) & 0xFFFF
    imm    = (instr >> 32) & 0xFFFFFFFF
    if off & 0x8000:   off -= 0x10000
    if imm & 0x80000000: imm -= 0x100000000
    return {"opcode": opcode, "dst": dst, "src": src, "offset": off, "imm": imm}

# ------------------------------------------------------------------
# 3. Register state tracker
# ------------------------------------------------------------------
class RegState:
    def __init__(self):
        self.known_addr = [None] * 11  # r0..r10
        self.known_val  = [None] * 11

    def set_addr(self, reg, addr):
        self.known_addr[reg] = addr
        self.known_val[reg] = None

    def set_val(self, reg, val):
        self.known_val[reg] = val
        self.known_addr[reg] = None

    def get_addr(self, reg):
        return self.known_addr[reg]

    def get_val(self, reg):
        return self.known_val[reg]

# ------------------------------------------------------------------
# 4. Disassembler + symbolic execution
# ------------------------------------------------------------------
def disassemble_instruction(instr, elf, text_addr, reg_state):
    if instr is None:
        return "<invalid>", "invalid", []

    op   = instr["opcode"]
    dst  = instr["dst"]
    src  = instr["src"]
    off  = instr["offset"]
    imm  = instr["imm"]
    flow = "continue"
    comments = []

    dst_name = f"r{dst}"
    src_name = f"r{src}"

    # -------------------------------------------------- MOV REG --------------------------------------------------
    if op == 0xbf:
        dis = f"{dst_name} = {src_name}"
        addr = reg_state.get_addr(src)
        val  = reg_state.get_val(src)
        if addr is not None:
            reg_state.set_addr(dst, addr)
        if val is not None:
            reg_state.set_val(dst, val)

    # -------------------------------------------------- MOV IMM --------------------------------------------------
    elif op == 0xb7:
        dis = f"{dst_name} = {imm:#x}"
        reg_state.set_val(dst, imm)

    elif op == 0xc7:
        dis = f"{dst_name} = (s64){imm:#x}"
        reg_state.set_val(dst, imm)

    # -------------------------------------------------- ADD/SUB IMM --------------------------------------------------
    elif op == 0x07:  # ADD IMM
        dis = f"{dst_name} += {imm:#x}"
        addr = reg_state.get_addr(dst)
        if addr is not None:
            reg_state.set_addr(dst, addr + imm)
        val = reg_state.get_val(dst)
        if val is not None:
            reg_state.set_val(dst, val + imm)

    elif op == 0x17:  # SUB IMM
        dis = f"{dst_name} -= {imm:#x}"
        addr = reg_state.get_addr(dst)
        if addr is not None:
            reg_state.set_addr(dst, addr - imm)
        val = reg_state.get_val(dst)
        if val is not None:
            reg_state.set_val(dst, val - imm)

    # -------------------------------------------------- ADD/SUB REG --------------------------------------------------
    elif op == 0x0f:  # ADD REG
        dis = f"{dst_name} += {src_name}"
        # Only track if both are known values
        v1 = reg_state.get_val(dst)
        v2 = reg_state.get_val(src)
        if v1 is not None and v2 is not None:
            reg_state.set_val(dst, v1 + v2)

    elif op == 0x1f:  # SUB REG
        dis = f"{dst_name} -= {src_name}"
        v1 = reg_state.get_val(dst)
        v2 = reg_state.get_val(src)
        if v1 is not None and v2 is not None:
            reg_state.set_val(dst, v1 - v2)

    # -------------------------------------------------- Memory Load (LDX) --------------------------------------------------
    elif op in (0x79, 0x71, 0x69, 0x61):
        base_addr = reg_state.get_addr(src)
        size = {0x79:8, 0x71:1, 0x69:2, 0x61:4}[op]
        dis = f"{dst_name} = *(u{size*8})({src_name}+{off:#x})"

        if base_addr is not None:
            addr = base_addr + off
            sec, sec_off = find_section_by_addr(elf, addr)
            if sec and sec.name not in (".text",):
                data = sec.data()
                if sec_off + size <= len(data):
                    val = int.from_bytes(data[sec_off:sec_off+size], "little")
                    comments.append(f"# loads {size}-byte 0x{val:x} from {sec.name}+0x{sec_off:x}")
                    reg_state.set_val(dst, val)
                    # Track as pointer if 64-bit
                    if size == 8:
                        reg_state.set_addr(dst, val)
                # Show first 64 bytes if it's a pointer
                if size == 8 and sec_off + 64 <= len(data):
                    chunk = data[sec_off:sec_off+64]
                    comments.append(f"# data at pointer ({sec.name}+0x{sec_off:x}):")
                    comments.extend(hexdump(chunk).split("\n"))

    # -------------------------------------------------- Memory Store (STX / ST) --------------------------------------------------
    elif op in (0x7b, 0x73, 0x6b, 0x63, 0x7d, 0x6d):
        base_addr = reg_state.get_addr(dst)
        size = {0x7b:8, 0x73:1, 0x6b:2, 0x63:4, 0x7d:8, 0x6d:1}[op]
        if op in (0x73, 0x6b, 0x63):
            value = imm
            dis = f"*(u{size*8})({dst_name}+{off:#x}) = {imm:#x}"
        else:
            value = reg_state.get_val(src)
            dis = f"*(u{size*8})({dst_name}+{off:#x}) = {src_name}"

        if base_addr is not None:
            addr = base_addr + off
            sec, sec_off = find_section_by_addr(elf, addr)
            if sec and sec.name not in (".text",):
                val_str = f"0x{value:x}" if value is not None else "?"
                comments.append(f"# stores {size}-byte {val_str} to {sec.name}+0x{sec_off:x}")

    # -------------------------------------------------- CALL --------------------------------------------------
    elif op == 0x85:
        if instr["src"] == 0:
            dis = f"call helper {imm:#x}"
            flow = "call_helper"
        elif instr["src"] == 1:
            dis = f"call pc{imm:+#x}"
            flow = "call_local"
        else:
            dis = f"invalid call src={instr['src']}"
            flow = "invalid"

    # -------------------------------------------------- EXIT --------------------------------------------------
    elif op == 0x95:
        dis = "exit"
        flow = "exit"

    # -------------------------------------------------- Jumps --------------------------------------------------
    elif op == 0x05: dis = f"goto {off:+d}"; flow = "jump"
    elif op == 0x15: dis = f"if {dst_name} == {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0x1d: dis = f"if {dst_name} == {src_name} goto {off:+d}";   flow = "branch"
    elif op == 0x25: dis = f"if {dst_name} > {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0x2d: dis = f"if {dst_name} > {src_name} goto {off:+d}";    flow = "branch"
    elif op == 0x35: dis = f"if {dst_name} >= {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0x3d: dis = f"if {dst_name} >= {src_name} goto {off:+d}";   flow = "branch"
    elif op == 0x45: dis = f"if {dst_name} & {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0x4d: dis = f"if {dst_name} & {src_name} goto {off:+d}";    flow = "branch"
    elif op == 0x55: dis = f"if {dst_name} != {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0x5d: dis = f"if {dst_name} != {src_name} goto {off:+d}";   flow = "branch"
    elif op == 0x65: dis = f"if {dst_name} & {imm:#x} != 0 goto {off:+d}"; flow = "branch"
    elif op == 0xa5: dis = f"if {dst_name} < {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0xad: dis = f"if {dst_name} < {src_name} goto {off:+d}";    flow = "branch"
    elif op == 0xb5: dis = f"if {dst_name} <= {imm:#x} goto {off:+d}"; flow = "branch"
    elif op == 0xbd: dis = f"if {dst_name} <= {src_name} goto {off:+d}";   flow = "branch"

    # -------------------------------------------------- LDIMM64 --------------------------------------------------
    elif op == 0x18:
        dis = f"{dst_name} = {imm:#x} ; (LDIMM64 low)"
        reg_state.set_val(dst, imm)

    # -------------------------------------------------- NOP --------------------------------------------------
    elif op == 0x00:
        dis = "nop"

    # -------------------------------------------------- Other ALU --------------------------------------------------
    else:
        dis = (f"unknown op={op:#02x} dst={dst_name} src={src_name} "
               f"off={off:#x} imm={imm:#x}")

    return dis, flow, comments


# ------------------------------------------------------------------
# 5. Main DFS walker
# ------------------------------------------------------------------
def main(filename):
    with open(filename, "rb") as f:
        elf = ELFFile(f)

        entry = elf.header["e_entry"]
        print(f"Entry point: {entry:#x}\n")

        text = elf.get_section_by_name(".text")
        if not text:
            print("No .text section")
            sys.exit(1)

        text_data = text.data()
        text_addr = text["sh_addr"]
        text_size = len(text_data)

        # === Find first data section (usually .data.rel.ro) ===
        data_section_base = None
        for sec in elf.iter_sections():
            if sec.name in (".data.rel.ro", ".data", ".bss", ".rodata") and sec['sh_addr']:
                data_section_base = sec['sh_addr']
                break
        if not data_section_base:
            print("Warning: No data section found. r10 will be unknown.")
            data_section_base = 0

        # === Initialize r10 as frame pointer ===
        initial_state = RegState()
        initial_state.set_addr(10, data_section_base)

        visited = set()
        stack = [(entry - text_addr, None, 0, initial_state)]

        while stack:
            off, ret_off, depth, reg_state = stack.pop()
            vaddr = va(off, text_addr)

            if off in visited:
                if ret_off is not None:
                    print(f"{' ' * depth}  ; return to {va(ret_off, text_addr):#x}")
                continue
            visited.add(off)

            instr = parse_bpf_instruction(text_data, off)
            if instr is None:
                print(f"{' ' * depth}[{vaddr:#x}] <invalid>")
                continue

            disasm, flow, comments = disassemble_instruction(instr, elf, text_addr, reg_state)

            print(f"{' ' * depth}[{vaddr:#x}] {disasm}")
            for c in comments:
                print(f"{' ' * depth}# {c}")

            next_off = off + 8

            if flow == "exit":
                if ret_off is not None:
                    print(f"{' ' * depth}  ; return to {va(ret_off, text_addr):#x}")
                continue

            if flow == "call_helper":
                if is_valid_offset(next_off, text_size):
                    stack.append((next_off, None, depth, reg_state))
                continue

            if flow == "call_local":
                target = off + 8 + (instr["imm"] * 8)
                if is_valid_offset(target, text_size):
                    new_state = RegState()
                    for i in range(1, 11):  # r1–r10
                        val = reg_state.get_val(i)
                        addr = reg_state.get_addr(i)
                        if val is not None:
                            new_state.set_val(i, val)
                        if addr is not None:
                            new_state.set_addr(i, addr)
                    stack.append((next_off, next_off, depth, reg_state))
                    stack.append((target, None, depth + 1, new_state))
                else:
                    print(f"{' ' * depth}  ; invalid call target {va(target, text_addr):#x}")
                    stack.append((next_off, None, depth, reg_state))
                continue

            if flow == "jump":
                target = off + 8 + (instr["offset"] * 8)
                if is_valid_offset(target, text_size):
                    stack.append((target, None, depth, reg_state))
                continue

            if flow == "branch":
                target = off + 8 + (instr["offset"] * 8)
                if is_valid_offset(target, text_size):
                    stack.append((target, None, depth, reg_state))
                if is_valid_offset(next_off, text_size):
                    stack.append((next_off, None, depth, reg_state))
                continue

            if is_valid_offset(next_off, text_size):
                stack.append((next_off, None, depth, reg_state))

        print(f"\nTotal unique instructions: {len(visited)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <program.so>")
        sys.exit(1)
    main(sys.argv[1])
