# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Windows integrated logon, NTLM or Kerberos and usually wrapped in SPNEGO, for the services that take it as plain
tokens and encrypt every message afterwards (WinRM, AD web services)."""
from . import auth, crypto, kerberos, ntlm
from .ldap_proto import note_logon

MORE, DONE, REFUSED = "more", "done", "refused"


class Negotiation:
    """account, seal and unseal are set once step() has returned DONE."""

    def __init__(self, c, service):
        self.c, self.service = c, service
        self.challenge = self.account = self.seal = self.unseal = None
        self.mechs = b""

    def step(self, blob):
        """One token of the client -> (MORE, DONE or REFUSED; our token or None)."""
        c, sp = self.c, ntlm.Spnego(blob)
        self.account = None
        if sp.kind == "krb5":
            return self._kerberos(sp)
        kind = ntlm.msg_type(sp.token) if sp.kind == "ntlm" else None
        if kind == 1:
            self.mechs = sp.mechs
            chal, self.challenge = ntlm.challenge(c.ctx.world, ntlm.client_flags(sp.token))
            return MORE, ntlm.spnego_resp(1, chal, ntlm.OID_NTLM) if sp.wrapped else chal
        if kind != 3 or not self.challenge:
            return REFUSED, None
        msg, self.challenge = ntlm.Auth3(sp.token, self.challenge), None
        c.emit(self.service + ".auth", mechanism="ntlm", **msg.info())
        res = c.ctx.auth.ntlm(c.src, msg, need_key=True)
        note_logon(c, msg.user, res, self.service)
        if not res.ok or not res.key:
            return REFUSED, None
        sealer = ntlm.Sealer(res.key, msg.flags)
        mic = sealer.mech_mic(self.mechs) if sp.mic and self.mechs else None
        self.account, self.unseal = res.account, sealer.unseal

        def seal(data):
            out = sealer.seal(data)
            return out[:16], out[16:]
        self.seal = seal
        return DONE, ntlm.spnego_resp(0, mic=mic) if sp.wrapped else None

    def _kerberos(self, sp):
        c = self.c
        try:
            raw, framed = kerberos.gss_token(sp.token)
            who = kerberos.Accepted(c.ctx.world, raw, 11, c.ctx.world.dc)
            etype, key = who.subkey or (who.etype, who.key)
            if etype == crypto.RC4_HMAC:                                 # its older wrap format is not implemented
                raise kerberos.Refused("ETYPE_NOSUPP")
        except (kerberos.Refused, ValueError, KeyError, IndexError) as e:
            c.emit(self.service + ".auth", mechanism="kerberos", refused=str(e)[:200])
            return REFUSED, None
        c.emit(self.service + ".auth", mechanism="kerberos", user=who.client, service="/".join(who.service)[:256])
        note_logon(c, who.client, auth.Result(auth.OK, who.account, key=who.key), self.service + " kerberos")
        w = kerberos.Wrapper(etype, key, True, who.seq)
        self.account, self.unseal = who.account, w.unwrap

        def seal(data):
            out = w.wrap(data, 28)                                       # header, trailer and confounder: 60 bytes in front
            return out[:60], out[60:]
        self.seal = seal
        rep = who.ap_rep()
        rep = kerberos.gss_frame(rep) if framed else rep
        return DONE, ntlm.spnego_resp(0, rep, sp.mech) if sp.wrapped else rep
