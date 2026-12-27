# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import collections
import json
import os
import stat
import tempfile
import unittest

from honeydc import auth, tokens, world


def make(d=None):
    seed, created, toks, problems = tokens.load_or_create(d or tempfile.mkdtemp())
    return world.World(seed, created, toks), problems


class Worlds(unittest.TestCase):
    def test_restart_is_identical(self):
        d = tempfile.mkdtemp()
        a, b = make(d)[0], make(d)[0]
        self.assertEqual((a.dns, a.sid, a.tokens), (b.dns, b.sid, b.tokens))
        self.assertEqual([(u.sam, u.rid) for u in a.users.values()], [(u.sam, u.rid) for u in b.users.values()])
        self.assertEqual({g.name: g.members for g in a.groups.values()}, {g.name: g.members for g in b.groups.values()})

    def test_installations_differ(self):
        a, b = make()[0], make()[0]
        self.assertNotEqual(a.sid, b.sid)
        self.assertFalse({t.password for t in a.tokens.values()} & {t.password for t in b.tokens.values()})

    def test_one_privileged_token_per_location(self):
        w, _ = make()
        self.assertEqual(sorted(w.tokens), sorted(tokens.LOCATIONS))
        self.assertEqual(len({t.user for t in w.tokens.values()}), len(tokens.LOCATIONS))
        for t in w.tokens.values():
            names = {g.name for g in w.groups_of(t.user)}
            self.assertTrue(names & {"Domain Admins", "Enterprise Admins", "Backup Operators"}, t)
            self.assertLessEqual(len(t.user), 20)

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_state_is_private(self):
        d = tempfile.mkdtemp()
        make(d)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, tokens.FILE)).st_mode), 0o600)

    def test_damaged_state_is_kept_aside(self):
        d = tempfile.mkdtemp()
        for bad in ("{", "[]", json.dumps({"seed": "zz", "created": 1, "tokens": []})):
            with open(os.path.join(d, tokens.FILE), "w") as f:
                f.write(bad)
            w, problems = make(d)
            self.assertTrue(problems and w.dns)
            with open(os.path.join(d, tokens.FILE + ".bad")) as f:
                self.assertEqual(f.read(), bad)

    def test_unwritable_data_dir_still_starts(self):
        f = tempfile.NamedTemporaryFile()                      # a file where a folder is expected
        w, problems = make(os.path.join(f.name, "x"))
        self.assertTrue(w.dns)
        self.assertTrue(any("cannot save" in p or "cannot read" in p for p in problems))

    def test_size_and_consistency(self):
        w, _ = make()
        self.assertGreater(len(w.users), 180)
        self.assertGreater(len(w.computers), 90)
        self.assertEqual(len(w.by_rid), len(w.users) + len(w.computers) + sum(not g.builtin for g in w.groups.values()))
        known = {u.sam for u in w.users.values()} | {c.sam for c in w.computers.values()} | set(w.groups)
        for g in w.groups.values():
            self.assertFalse(set(g.members) - known, g.name)
        for u in w.users.values():
            self.assertLessEqual(u.created, w.created)
            self.assertIs(w.find("X\\" + u.sam.upper()), u)
            self.assertIs(w.find(u.sam + "@" + w.dns), u)
            self.assertIs(w.find(w.dn(u)), u)
        for t in w.tokens.values():
            for s in w.users[t.user.lower()].spns:
                host = s.split("/")[1].split(".")[0]
                self.assertIn(host.upper(), w.computers)

    def test_names_are_unique_in_every_company(self):
        # as Active Directory demands; Samba refuses to start with a double name
        for _ in range(60):
            w, _ = make()
            people = [*w.users.values(), *w.computers.values()]
            for what in ([s.lower() for o in people for s in o.spns], [o.rid for o in [*people, *w.groups.values()] if o.rid],
                         [("%s,%s" % (u.cn, u.ou)).lower() for u in w.users.values()], [n.lower() for n in [*w.users, *w.groups, *(c + "$" for c in w.computers)]]):
                self.assertEqual([x for x, n in collections.Counter(what).items() if n > 1], [])

    def test_logon_dates_move_but_stay_in_the_past(self):
        w, _ = make()
        u = next(u for u in w.users.values() if u.dept and u.enabled)
        now = w.created + 400 * world.DAY
        self.assertLess(w.last_logon(u, now), now)
        self.assertGreater(w.last_logon(u, now), now - 20 * world.DAY)
        self.assertLessEqual(w.password_set(u, now), now)


class Logons(unittest.TestCase):
    def setUp(self):
        self.w, _ = make()
        self.a = auth.Auth(self.w)

    def test_token(self):
        t = self.w.tokens["gpp"]
        self.assertTrue(self.a.password("1.1.1.1", t.user, t.password).ok)
        for _ in range(20):
            self.assertFalse(self.a.password("1.1.1.1", t.user, "nope").ok)

    def test_guessing_pays_off_once(self):
        u = next(u for u in self.w.users.values() if u.dept and u.enabled)
        res = [self.a.password("1.1.1.1", u.sam, "try%d" % i).ok for i in range(12)]
        self.assertEqual(res.count(True), 1)
        n = res.index(True)
        self.assertTrue(3 <= n <= 8, n)
        self.assertTrue(self.a.password("1.1.1.1", u.sam, "try%d" % n).ok)
        self.assertFalse(self.a.password("2.2.2.2", u.sam, "try%d" % n).ok)

    def test_unknown_and_disabled_never_get_in(self):
        for name, want in (("nobody.here", auth.UNKNOWN), ("Guest", auth.DISABLED), ("krbtgt", auth.DISABLED)):
            for _ in range(12):
                self.assertEqual(self.a.password("1.1.1.1", name, "x").status, want)

    def test_non_ascii_password(self):
        self.assertFalse(self.a.password("1.1.1.1", self.w.tokens["ldap"].user, "é☃").ok)


if __name__ == "__main__":
    unittest.main()
