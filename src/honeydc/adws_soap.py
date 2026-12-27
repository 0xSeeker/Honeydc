# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""SOAP envelopes and faults of Active Directory Web Services, as [MS-ADDM] describes them."""
from .nbfx import node

MS = "http://schemas.microsoft.com/2008/1/ActiveDirectory"
NS = {"s": "http://www.w3.org/2003/05/soap-envelope", "a": "http://www.w3.org/2005/08/addressing", "ad": MS, "addata": MS + "/Data",
      "adlq": MS + "/Dialect/LdapQuery", "wsen": "http://schemas.xmlsoap.org/ws/2004/09/enumeration",
      "wxf": "http://schemas.xmlsoap.org/ws/2004/09/transfer", "da": "http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess",
      "xsi": "http://www.w3.org/2001/XMLSchema-instance", "xsd": "http://www.w3.org/2001/XMLSchema",
      "wsman": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd", "wsa2004": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
      "ca": MS + "/CustomActions", "sera": "http://schemas.microsoft.com/2003/10/Serialization/Arrays"}


class Fault(Exception):
    """Answered as a SOAP fault. subcode is `prefix:Name`; ldap is (result code, Windows code, text, diagnostic, matched DN)."""

    def __init__(self, action, subcode, reason, receiver=False, ldap=None, error=None, detail="FaultDetail", space=MS):
        super().__init__(reason)
        self.action, self.subcode, self.reason, self.receiver, self.ldap, self.error = action, subcode, reason, receiver, ldap, error
        self.detail, self.space = detail, space


def text(root, path, default=""):
    return (root.findtext(path, None, NS) or default).strip()


def envelope(action, relates, *body):
    must = {"s:mustUnderstand": "1"}
    return node("s:Envelope", node("s:Header", node("a:Action", action, more=must), *([node("a:RelatesTo", relates)] if relates else []),
                                   node("a:To", NS["a"] + "/anonymous", more=must)),
                node("s:Body", *body), xmlns={"s": NS["s"], "a": NS["a"]})


def spaces(*prefixes):
    return {p: NS[p] for p in prefixes}


def fault_body(f):
    detail = []
    if f.ldap:
        code, win32, message, diagnostic, matched = f.ldap
        detail = [node("DirectoryError", node("Message", message), node("ErrorCode", str(code)), node("ExtendedErrorMessage", diagnostic),
                       node("MatchedDN", matched), node("ShortMessage", "EDirectoryOperation"), node("Win32ErrorCode", str(win32)))]
    elif f.error:
        detail = [node("Error", f.error)]
    prefix, _, name = f.subcode.partition(":")
    return node("s:Fault", node("s:Code", node("s:Value", "s:Receiver" if f.receiver else "s:Sender"), node(
        "s:Subcode", node("s:Value", "%s:%s" % (prefix, name), xmlns=spaces(prefix)))),
        node("s:Reason", node("s:Text", f.reason, more={"xml:lang": "en-US"})),
        *([node("s:Detail", node(f.detail, *detail, xmlns={"": f.space, "xsi": NS["xsi"], "xsd": NS["xsd"]}))] if detail else []))


def missing(closest):
    return Fault(NS["wsa2004"] + "/fault", "wsa2004:DestinationUnreachable", "The failed operation was attempted on a nonexistent "
                 "directory object.", True, (32, 8240, "The object does not exist.", "0000208D: NameErr: DSID-0310028D, problem 2001 "
                                             "(NO_OBJECT), data 0, best match of:\n\t'%s'\n" % closest, closest))


DENIED = Fault("http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", "wsman:AccessDenied", "The operation failed due to insufficient "
               "access rights.", ldap=(50, 5, "The user has insufficient access rights.", "00002098: SecErr: DSID-031514A0, problem 4003 "
                                       "(INSUFF_ACCESS_RIGHTS), data 0\n", ""))
NOT_SUPPORTED = Fault(NS["a"] + "/fault", "a:ActionNotSupported", "The message with Action '%s' cannot be processed at the receiver, due to a "
                      "ContractFilter mismatch at the EndpointDispatcher. This may be because of either a contract mismatch (mismatched "
                      "Actions between sender and receiver) or a binding/security mismatch between the sender and the receiver.  Check that "
                      "sender and receiver have the same contract and the same binding (including security requirements, e.g. Message, "
                      "Transport, None).")
