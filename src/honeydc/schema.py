# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The subschema entry (CN=Aggregate). Client libraries read it to know which attributes exist and which hold one
value; collectors such as BloodHound stop without it."""
import functools
import pathlib


@functools.lru_cache(1)
def load():
    """-> (attributeTypes, objectClasses) as LDAP definition strings."""
    attrs, classes = [], []
    for line in pathlib.Path(__file__).with_name("schema.txt").read_text(encoding="utf-8").splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "a":
            oid, name, syntax, one = rest.split(" ")
            attrs.append("( %s NAME '%s' SYNTAX '%s'%s )" % (oid, name, syntax, " SINGLE-VALUE" if one == "1" else ""))
        elif kind == "c":
            oid, name, definition = rest.split(" ", 2)
            classes.append("( %s NAME '%s' %s )" % (oid, name, definition))
    return attrs, classes


@functools.lru_cache(1)
def types():
    """-> {attribute name in lower case: OID of its LDAP type}."""
    lines = pathlib.Path(__file__).with_name("schema.txt").read_text(encoding="utf-8").splitlines()
    return {f[2].lower(): f[3] for f in (line.split(" ") for line in lines) if f[0] == "a"}
