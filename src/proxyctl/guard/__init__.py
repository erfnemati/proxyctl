"""Guard: the kill switch (nftables) and split DNS (dnsmasq, DoH through the proxy).

plan.py turns the guard settings, the DNS rules and the kill list plus what the machine looks
like now into a `GuardPlan` (pure data). nft.py, dnsmasq.py and doh.py render it into files.
env.py reads the machine; apply.py turns guard on and off, safely; wrap.py starts v2rayN under
the allowed group.
"""
import os

NFT_FILE = "ruleset.nft"


def render_files(plan, guard_dir):
    """{file name: text} of every generated guard file for a plan."""
    from proxyctl.guard import dnsmasq, doh, nft
    main, lists = dnsmasq.render(plan, os.path.join(guard_dir, dnsmasq.LISTS))
    return {NFT_FILE: nft.render(plan), dnsmasq.MAIN: main, dnsmasq.LISTS: lists,
            doh.FILE: doh.render(plan)}
