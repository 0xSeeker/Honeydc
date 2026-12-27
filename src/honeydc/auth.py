# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Who gets in. Rules (docs/design.md, "Logins"):
- a honeytoken with its password succeeds, and we hold the password, so sessions are signed like real ones;
- an existing account with a wrong password is refused 3 to 8 times per source, then let in, so guessing pays off
  for the intruder; the password that worked is remembered for that source and the others keep failing;
- unknown and disabled accounts are refused, as on a real domain controller."""
import collections
import dataclasses
import hashlib
import hmac

from . import crypto

OK, UNKNOWN, BAD_PASSWORD, DISABLED = "ok", "unknown-user", "bad-password", "disabled"
MAX_SOURCES = 10000


@dataclasses.dataclass
class Result:
    status: str
    account: object = None
    key: bytes = None                 # session key; None with status ok means a guest session (nothing to sign with)
    fake: bool = False                # let in without knowing the password
    anonymous: bool = False

    @property
    def ok(self):
        return self.status == OK

    @property
    def guest(self):
        return self.ok and self.key is None and not self.anonymous


def common_passwords(world):
    """What password sprays try. Recognising one lets the decoy sign the session it pretends to grant."""
    words = ["Password", "Welcome", "Spring", "Summer", "Autumn", "Winter", "Fall", "Changeme", "Company", "Admin",
             "P@ssw0rd", "Passw0rd", world.company.split()[0], world.netbios.capitalize()]
    out = ["", "password", "admin", "123456", "12345678", "123456789", "qwerty", "azerty", "letmein", "welcome",
           "Password", "P@ssw0rd", "Passw0rd", "changeme", "Azerty123", "Qwerty123", "Admin123", "Test1234", "secret"]
    for w in words:
        for s in ("1", "1!", "12", "123", "123!", "1234", "01", "!", "@123"):
            out.append(w + s)
        for y in range(2022, 2028):
            out += ["%s%d" % (w, y), "%s%d!" % (w, y)]
    return out


class Auth:
    def __init__(self, world):
        self.world = world
        self.tries = collections.OrderedDict()                 # (source, account) -> failures so far
        self.learned = collections.OrderedDict()               # (source, account) -> password, or None if unknown
        self._common = None

    def _limit(self, src, user):
        h = hashlib.sha256(("%s|%s|%s" % (self.world.seed, src, user)).encode()).digest()
        return 3 + h[0] % 6

    def _remember(self, table, key, value):
        table[key] = value
        table.move_to_end(key)
        while len(table) > MAX_SOURCES:
            table.popitem(last=False)

    def _count(self, src, user):
        k = (src, user.sam)
        n = self.tries.get(k, 0) + 1
        self._remember(self.tries, k, n)
        return n > self._limit(src, user.sam)

    def lookup(self, name):
        u = self.world.find(name)
        if u is None:
            return None, UNKNOWN
        if not getattr(u, "enabled", True):
            return u, DISABLED
        return u, OK

    def known_password(self, src, user):
        """The password this source may use for the account, if the decoy knows it."""
        pw = getattr(user, "password", None)
        return pw if pw is not None else self.learned.get((src, user.sam))

    def password(self, src, name, password):
        """Clear-text logon (LDAP simple bind)."""
        user, st = self.lookup(name)
        if st != OK:
            return Result(st, user)
        k = (src, user.sam)
        if getattr(user, "password", None) is not None or self.learned.get(k) is not None:
            good = hmac.compare_digest(self.known_password(src, user).encode(), password.encode())
            return Result(OK if good else BAD_PASSWORD, user, key=b"" if good else None,
                          fake=good and user.password is None)
        if k in self.learned or (hasattr(user, "password") and self._count(src, user)):
            self._remember(self.learned, k, password)
            return Result(OK, user, key=b"", fake=True)
        return Result(BAD_PASSWORD, user)

    def ntlm(self, src, msg, need_key=False):
        """msg: ntlm.Auth3. need_key: the client will sign or encrypt, so a logon whose password stays unknown to the
        decoy must be refused, or the session would break at its first message."""
        if msg.anonymous:
            return Result(OK, anonymous=True)
        user, st = self.lookup(msg.user)
        if st != OK:
            return Result(st, user)
        k = (src, user.sam)
        pw = self.known_password(src, user)
        if pw is not None:
            key = msg.verify(crypto.nt_hash(pw))
            return Result(OK if key else BAD_PASSWORD, user, key=key, fake=bool(key) and user.password is None)
        if not hasattr(user, "password"):                      # computer accounts: nothing to guess
            return Result(BAD_PASSWORD, user)
        if k not in self.learned and not self._count(src, user):
            return Result(BAD_PASSWORD, user)
        guess, key = self._guess(msg)
        if need_key and key is None:
            return Result(BAD_PASSWORD, user)
        self._remember(self.learned, k, guess)
        return Result(OK, user, key=key, fake=True)

    def kerberos(self, src, user, check):
        """check(password) says whether the client's timestamp was encrypted with it. Unlike the other two this never lets
        a guess in: the reply has to be encrypted with the real password."""
        pw = self.known_password(src, user)
        good = pw is not None and check(pw)
        return Result(OK if good else BAD_PASSWORD, user, key=b"" if good else None,
                      fake=good and getattr(user, "password", None) is None)

    def change(self, src, user, password):
        """A password the intruder set for an account that is not a honeytoken: it works from now on, for them only."""
        self._remember(self.learned, (src, user.sam), password)

    def _guess(self, msg):
        if self._common is None:
            self._common = [(p, crypto.nt_hash(p)) for p in common_passwords(self.world)]
        for pw, h in self._common:
            key = msg.verify(h)
            if key:
                return pw, key
        return None, None
