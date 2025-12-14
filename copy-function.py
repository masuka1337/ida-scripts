import ida_funcs
import ida_kernwin
import ida_lines
import ida_ua

ea = ida_kernwin.get_screen_ea()
func = ida_funcs.get_func(ea)
if not func:
    print("No function at cursor")
    raise SystemExit

insn = ida_ua.insn_t()
cur = func.start_ea
lines = []

while cur < func.end_ea:
    if ida_ua.decode_insn(insn, cur):
        line = ida_lines.generate_disasm_line(
            cur,
            ida_lines.GENDSM_REMOVE_TAGS
        )
        if line:
            lines.append(line)
        cur += insn.size
    else:
        cur += 1

text = "\n".join(lines)

viewer = ida_kernwin.simplecustviewer_t()
title = "Function @ 0x%X" % func.start_ea
if viewer.Create(title):
    for l in text.splitlines():
        viewer.AddLine(l)
    viewer.Show()
