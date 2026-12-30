"""pfctl as far as proxyctl uses it: one main ruleset, anchors with rules and tables, and the
count of who wants pf on."""
import re


class FakePf:
    MAIN = 'scrub-anchor "com.apple/*" all fragment reassemble\nanchor "com.apple/*" all\n'

    def __init__(self):
        self.main = self.MAIN
        self.anchors = {}           # name -> [rules]
        self.tables = {}            # (anchor, table) -> {addresses}
        self.tokens = []
        self.by_hand = False        # turned on with `pfctl -e`
        self.refuses = False
        self.next = 100

    @property
    def on(self):
        return self.by_hand or bool(self.tokens)

    def run(self, cmd):
        if cmd[0] == "/bin/sh":
            assert cmd[2] == "pfctl -E 2>&1", cmd
            self.next += 1
            self.tokens.append(str(self.next))
            return 0, f"pf enabled\nToken : {self.next}\n"
        args = [a for a in cmd[1:] if a != "-q"]
        anchor = None
        if args[0] == "-a":
            anchor, args = args[1], args[2:]
        if args[0] == "-n":
            return (1 if self.refuses else 0), ""
        if args[0] == "-f":
            if self.refuses:
                return 1, ""
            assert anchor, "the main rules must never be loaded"
            with open(args[1]) as f:
                self.load(anchor, f.read())
            return 0, ""
        if args[0] == "-F":
            assert anchor and args[1] in ("rules", "Tables"), "only guard's own anchor"
            if args[1] == "rules":
                self.anchors.pop(anchor, None)
            else:
                self.tables = {k: v for k, v in self.tables.items() if k[0] != anchor}
            return 0, ""
        if args[0] == "-X":
            self.tokens.remove(args[1])
            return 0, ""
        if args[0] == "-t":
            table = self.tables.get((anchor, args[1]))
            if table is None:
                return 1, ""
            if args[3] == "add":
                table.update(args[4:])
            return 0, "".join(f"   {a}\n" for a in sorted(table)) if args[3] == "show" else ""
        what = args[1]
        if what == "rules":
            return 0, self.main if anchor is None else "\n".join(self.anchors.get(anchor, []))
        if what == "info":
            return 0, "Status: Enabled for 0 days\n" if self.on else "Status: Disabled\n"
        if what == "References":
            return 0, "TOKENS:\n" + "".join(f"  1 pfctl {t} 0\n" for t in self.tokens)
        raise AssertionError(cmd)

    def load(self, anchor, text):
        lines = [x for x in text.splitlines() if x and not x.startswith("#")]
        self.anchors[anchor] = [x for x in lines if not x.startswith("table")]
        for x in lines:
            m = re.match(r"table <(\w+)> persist(?: \{(.*)\})?$", x)
            if m and m.group(2) is None:
                self.tables.setdefault((anchor, m.group(1)), set())
            elif m:
                self.tables[(anchor, m.group(1))] = set(m.group(2).split())
