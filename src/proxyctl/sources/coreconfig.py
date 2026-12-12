"""Import a connection from a core's own config file (an Xray config such as v2rayN writes).

The outbound with the given tag is taken together with the outbounds it dials through
(proxySettings.tag, streamSettings.sockopt.dialerProxy), so chained setups keep working. The
result is a `raw` connection that only that core can run.
"""
import copy


class ConfigError(ValueError):
    """Safe to print."""


def outbounds_for(cfg, tag="proxy"):
    """The outbound tagged `tag` and the ones it dials through, main one first."""
    if isinstance(cfg, dict) and "protocol" in cfg:
        return [copy.deepcopy(cfg)]
    obs = cfg.get("outbounds", []) if isinstance(cfg, dict) else cfg
    if not isinstance(obs, list) or not obs or not all(isinstance(o, dict) for o in obs):
        raise ConfigError("no outbounds in that config")
    if "type" in obs[0] and "protocol" not in obs[0]:
        raise ConfigError("this is a sing-box config; pick a profile that runs on Xray")
    by_tag = {o.get("tag"): o for o in obs}
    if tag not in by_tag:
        raise ConfigError(f"no outbound tagged '{tag}'; tags there: "
                          + ", ".join(str(t) for t in by_tag))
    keep, todo = [tag], [by_tag[tag]]
    while todo:
        o = todo.pop()
        for t in ((o.get("proxySettings") or {}).get("tag"),
                  ((o.get("streamSettings") or {}).get("sockopt") or {}).get("dialerProxy")):
            if t and t not in keep and t in by_tag:
                keep.append(t)
                todo.append(by_tag[t])
    return [copy.deepcopy(by_tag[t]) for t in keep]
