# -*- coding: utf-8 -*-

import glob
import os

import ida_bytes
import ida_diskio
import idaapi
import idautils
import idc
import yara_x

VERSION = "0.3"
YARARULES_CFGFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "findcrypt3.yar")

try:

    class Kp_Menu_Context(idaapi.action_handler_t):
        def __init__(self):
            idaapi.action_handler_t.__init__(self)

        @classmethod
        def get_name(self):
            return self.__name__

        @classmethod
        def get_label(self):
            return self.label

        @classmethod
        def register(self, plugin, label):
            self.plugin = plugin
            self.label = label
            instance = self()
            return idaapi.register_action(
                idaapi.action_desc_t(
                    self.get_name(),  # Name. Acts as an ID. Must be unique.
                    instance.get_label(),  # Label. That's what users see.
                    instance,  # Handler. Called when activated, and for updating
                )
            )

        @classmethod
        def unregister(self):
            """Unregister the action.
            After unregistering the class cannot be used.
            """
            idaapi.unregister_action(self.get_name())

        @classmethod
        def activate(self, ctx):
            # dummy method
            return 1

        @classmethod
        def update(self, ctx):
            if ctx.widget_type == idaapi.BWN_DISASM:
                return idaapi.AST_ENABLE_FOR_WIDGET
            return idaapi.AST_DISABLE_FOR_WIDGET

    class Searcher(Kp_Menu_Context):
        def activate(self, ctx):
            self.plugin.search()
            return 1

except:
    pass


p_initialized = False


# --------------------------------------------------------------------------
# Yara search result chooser
# --------------------------------------------------------------------------
class YaraSearchResultChooser(idaapi.Choose):
    def __init__(self, title, items, flags=0, width=None, height=None, embedded=False, modal=False):
        idaapi.Choose.__init__(
            self,
            title,
            [
                ["Address", idaapi.Choose.CHCOL_HEX | 10],
                ["Rules file", idaapi.Choose.CHCOL_PLAIN | 12],
                ["Name", idaapi.Choose.CHCOL_PLAIN | 25],
                ["String", idaapi.Choose.CHCOL_PLAIN | 25],
                ["Value", idaapi.Choose.CHCOL_PLAIN | 40],
                ["Hex", idaapi.Choose.CHCOL_PLAIN | 45],
            ],
            flags=flags,
            width=width,
            height=height,
            embedded=embedded,
        )
        self.items = items
        self.selcount = 0
        self.n = len(items)

    def OnClose(self):
        return

    def OnSelectLine(self, n):
        self.selcount += 1
        idc.jumpto(self.items[n][0])

    def OnGetLine(self, n):
        res = self.items[n]
        res = [idc.atoa(res[0]), res[1], res[2], res[3], res[4], res[5]]
        return res

    def OnGetSize(self):
        n = len(self.items)
        return n

    def show(self):
        return self.Show() >= 0


# --------------------------------------------------------------------------
# Plugin
# --------------------------------------------------------------------------
class Findcrypt_Plugin_t(idaapi.plugin_t):
    comment = "Findcrypt plugin for IDA Pro (using yara-x framework)"
    help = "todo"
    wanted_name = "Findcrypt"
    wanted_hotkey = "Ctrl-Alt-F"
    flags = idaapi.PLUGIN_KEEP

    def init(self):
        global p_initialized

        # register popup menu handlers
        try:
            Searcher.register(self, "Findcrypt")
        except:
            pass

        if p_initialized is False:
            p_initialized = True
            self.user_directory = self.get_user_directory()
            idaapi.register_action(idaapi.action_desc_t("Findcrypt", "Find crypto constants", Searcher(), None, None, 0))
            idaapi.attach_action_to_menu("Search", "Findcrypt", idaapi.SETMENU_APP)
            print("=" * 80)
            print("Findcrypt v{0} by David BERARD, adapted for yara-x, 2025".format(VERSION))
            print("Findcrypt search shortcut key is Ctrl-Alt-F")
            print("Global rules in %s" % YARARULES_CFGFILE)
            print("User-defined rules in %s/*.yar" % self.user_directory)
            print("=" * 80)

        return idaapi.PLUGIN_KEEP

    def term(self):
        pass

    def toVirtualAddress(self, offset, segments):
        va_offset = 0
        for seg in segments:
            if seg[1] <= offset < seg[2]:
                va_offset = seg[0] + (offset - seg[1])
        return va_offset

    def get_user_directory(self):
        user_dir = ida_diskio.get_user_idadir()
        plug_dir = os.path.join(user_dir, "plugins")
        res_dir = os.path.join(plug_dir, "findcrypt-yarax")
        if not os.path.exists(res_dir):
            os.makedirs(res_dir, 0o755)
        return res_dir

    def get_rules_files(self):
        rules_filepaths = []
        if os.path.exists(YARARULES_CFGFILE):
            rules_filepaths.append(YARARULES_CFGFILE)
        for fpath in glob.glob(os.path.join(self.user_directory, "*.yar")):
            rules_filepaths.append(fpath)
        return rules_filepaths

    def search(self):
        memory, offsets = self._get_memory()
        rules = self.compile_rules()
        values = self.yarasearch(memory, offsets, rules)
        c = YaraSearchResultChooser("Findcrypt results", values)
        r = c.show()

    def compile_rules(self):
        compiler = yara_x.Compiler()
        for filepath in self.get_rules_files():
            with open(filepath, "r") as f:
                compiler.add_source(f.read())  # Removed namespace argument
        return compiler.build()

    def yarasearch(self, memory, offsets, rules):
        print(">>> start yara-x search")
        values = []
        scanner = yara_x.Scanner(rules)
        matches = scanner.scan(memory)
        for match in matches.matching_rules:  # Use matching_rules instead of iterating matches directly
            for string in match.strings:
                for instance in string.matches:
                    name = match.identifier  # Use identifier instead of rule
                    if name.endswith("_API"):
                        try:
                            name = name + "_" + idc.GetString(self.toVirtualAddress(instance.offset, offsets))
                        except:
                            pass
                    value = [
                        self.toVirtualAddress(instance.offset, offsets),
                        match.namespace if hasattr(match, "namespace") else os.path.basename(match.source),  # Fallback to source file name
                        name + "_" + hex(self.toVirtualAddress(instance.offset, offsets)).lstrip("0x").rstrip("L").upper(),
                        string.identifier,
                        repr(instance.data),
                        instance.data.hex().upper(),
                    ]
                    idaapi.set_name(value[0], name + "_" + hex(self.toVirtualAddress(instance.offset, offsets)).lstrip("0x").rstrip("L").upper(), 0)
                    values.append(value)
        print("<<< end yara-x search")
        return values

    def _get_memory(self):
        result = bytearray()
        segment_starts = [ea for ea in idautils.Segments()]
        offsets = []
        start_len = 0
        for start in segment_starts:
            end = idc.get_segm_attr(start, idc.SEGATTR_END)
            result += ida_bytes.get_bytes(start, end - start)
            offsets.append((start, start_len, len(result)))
            start_len = len(result)
        return bytes(result), offsets

    def run(self, arg):
        self.search()


# register IDA plugin
def PLUGIN_ENTRY():
    return Findcrypt_Plugin_t()
