# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Writes samba/windows.patch from a list of small search-and-replace edits, so the patch stays readable and easy to
   change. Point it at an unpacked Samba source tree (the same version as samba/Dockerfile builds):

     apt-get source --download-only samba && dpkg-source -x samba_*.dsc samba-src
     python3 samba/mkpatch.py samba-src

   The patch applies to Samba, so it is under Samba's licence (GPL-3.0-or-later), not this file's. This generator is
   HoneyDC's own and does not become part of the patch."""
import os, shutil, subprocess, sys
root = sys.argv[1]
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "windows.patch")
edits = [
("auth/ntlmssp/ntlmssp_util.c", """		NTLMSSP_WINDOWS_MAJOR_VERSION_6,
		NTLMSSP_WINDOWS_MINOR_VERSION_1,
		0x00, 0x00, /* product build */
""", """		0x0A, 0x00,
		0x7C, 0x4F, /* product build 20348 */
"""),
("source3/include/smb.h", "#define SAMBA_MAJOR_NBT_ANNOUNCE_VERSION 0x06", "#define SAMBA_MAJOR_NBT_ANNOUNCE_VERSION 0x0A"),
("source3/include/smb.h", "#define SAMBA_MINOR_NBT_ANNOUNCE_VERSION 0x01", "#define SAMBA_MINOR_NBT_ANNOUNCE_VERSION 0x00"),
("source3/registry/reg_backend_current_version.c", """	fstr_sprintf(sysversion, "%d.%d", SAMBA_MAJOR_NBT_ANNOUNCE_VERSION,
		     SAMBA_MINOR_NBT_ANNOUNCE_VERSION);

	regval_ctr_addvalue_sz(values, "CurrentVersion", sysversion);
""", """	fstr_sprintf(sysversion, "6.3");

	regval_ctr_addvalue_sz(values, "CurrentVersion", sysversion);
	regval_ctr_addvalue_sz(values, "CurrentBuild", "20348");
	regval_ctr_addvalue_sz(values, "CurrentBuildNumber", "20348");
	regval_ctr_addvalue_sz(values, "ProductName", "Windows Server 2022 Standard");
	regval_ctr_addvalue_sz(values, "InstallationType", "Server");
"""),
("source3/param/loadparm.c", """	comment = talloc_asprintf(talloc_tos(), "IPC Service (%s)",
				  Globals.server_string);
""", """	comment = talloc_strdup(talloc_tos(), "Remote IPC");
"""),
("source3/smbd/smb2_negprot.c", """	memcpy(&blob_out.data[16], blob.data, blob.length);

	data_blob_free(&blob);
""", """	/* a real server shows a random GUID here, not its name */
	{
		struct GUID guid;
		struct GUID_ndr_buf buf = { .buf = {0}, };
		const char *s = lp_parm_const_string(
			GLOBAL_SECTION_SNUM, "honeydc", "server guid", NULL);

		if (s != NULL && NT_STATUS_IS_OK(GUID_from_string(s, &guid))) {
			GUID_to_ndr_buf(&guid, &buf);
			memcpy(blob_out.data, buf.buf, 16);
		}
	}

	memcpy(&blob_out.data[16], blob.data, blob.length);

	data_blob_free(&blob);
"""),
("source3/smbd/smb2_negprot.c", "NOPROTO", None),
("source3/smbd/smb2_process.c", """		   tsocket_address_string(remote_address, talloc_tos()),
""", None),
("librpc/rpc/dcesrv_core.c", """	/* call the dispatch function */
	status = call->context->iface->dispatch(call, call, call->r);
""", """	/* every RPC call, from the AD DC and from the rpcd_* workers (which ignore the class level) */
	DEBUG(0, ("HDC-RPC %s|%s|%s|%u\\n",
		tsocket_address_string(call->conn->remote_address, call),
		dcesrv_call_account_name(call),
		call->context->iface->name,
		(unsigned)call->pkt.u.request.opnum));

	/* call the dispatch function */
	status = call->context->iface->dispatch(call, call, call->r);
"""),
("source4/rpc_server/drsuapi/dcesrv_drsuapi.c", """			case DRSUAPI_DS_NAME_FORMAT_NT4_ACCOUNT_NAME_SANS_DOMAIN_EX:
			case DRSUAPI_DS_NAME_FORMAT_NT4_ACCOUNT_NAME_SANS_DOMAIN:
			case DRSUAPI_DS_NAME_FORMAT_STRING_SID_NAME:
""", """			case DRSUAPI_DS_NAME_FORMAT_NT4_ACCOUNT_NAME_SANS_DOMAIN_EX:
			case DRSUAPI_DS_NAME_FORMAT_NT4_ACCOUNT_NAME_SANS_DOMAIN: {
				struct drsuapi_DsNameRequest1 *q = &r->in.req->req1;
				uint32_t i;

				/* Windows knows an account without its domain, too */
				for (i = 0; i < q->count; i++) {
					if (q->names[i].str != NULL && strchr(q->names[i].str, '\\\\') == NULL) {
						q->names[i].str = talloc_asprintf(mem_ctx, "%s\\\\%s",
							lpcfg_workgroup(dce_call->conn->dce_ctx->lp_ctx),
							q->names[i].str);
						W_ERROR_HAVE_NO_MEMORY(q->names[i].str);
					}
				}
				q->format_offered = DRSUAPI_DS_NAME_FORMAT_NT4_ACCOUNT;
				return dcesrv_drsuapi_CrackNamesByNameFormat(b_state->sam_ctx, mem_ctx, q, &r->out.ctr->ctr1);
			}
			case DRSUAPI_DS_NAME_FORMAT_STRING_SID_NAME:
"""),
("source4/rpc_server/drsuapi/getncchanges.c", """	werr = dsdb_schema_pfm_from_drsuapi_pfm(&req10->mapping_ctr, true,
						mem_ctx, &pfm_remote, NULL);

	/* We were supplied a partial attribute set, without the prefix map! */
""", """	werr = dsdb_schema_pfm_from_drsuapi_pfm(&req10->mapping_ctr, true,
						mem_ctx, &pfm_remote, NULL);

	if (!W_ERROR_IS_OK(werr) && req10->mapping_ctr.num_mappings > 0) {
		/* HoneyDC: impacket and other tools send a prefixMap without the trailing
		   schemaInfo entry; decode it as a plain prefixMap so their attids resolve */
		werr = dsdb_schema_pfm_from_drsuapi_pfm(&req10->mapping_ctr, false,
						mem_ctx, &pfm_remote, NULL);
	}

	/* We were supplied a partial attribute set, without the prefix map! */
"""),
("third_party/heimdal/lib/krb5/rd_req.c", """	res = krb5_principal_compare (context, p1, p2);
	krb5_free_principal (context, p1);
""", """	/* like Windows: the case of the realm does not matter */
	res = krb5_principal_compare_any_realm (context, p1, p2) &&
	    strcasecmp (krb5_principal_get_realm (context, p1),
			krb5_principal_get_realm (context, p2)) == 0;
	krb5_free_principal (context, p1);
"""),
]
shutil.rmtree("ab", ignore_errors=True)
texts = {}
for path, old, new in edits:
    s = texts.setdefault(path, open(os.path.join(root, path)).read())
    if old == "NOPROTO":
        i = s.index("No protocol supported !")
        a = s.index("\n", i) + 1
        b = s.rindex("\n", 0, s.index("exit_server_cleanly(\"no protocol supported", a)) + 1
        print("removed:\n" + s[a:b])
        s = s[:s.rindex("		bool ok;", 0, i)] + s[s.rindex("\n", 0, i) + 1:a] + "		/* Windows without SMB1 closes the connection without an answer */\n" + s[b:]
    elif new is None:
        i = s.rindex("\n", 0, s.rindex("DEBUG", 0, s.rindex(old))) + 1
        s = s[:i] + """	DEBUGC(DBGC_AUTH_AUDIT_JSON, 3, ("HDC-SMB %s|%s\\n",
		tsocket_address_string(remote_address, talloc_tos()),
		tsocket_address_string(local_address, talloc_tos())));

""" + s[i:]
    else:
        assert s.count(old) == 1, (path, s.count(old), old[:50])
        s = s.replace(old, new)
    texts[path] = s
diff = ""
for path, s in texts.items():
    for d, t in (("a", open(os.path.join(root, path)).read()), ("b", s)):
        p = os.path.join("ab", d, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(t)
    diff += subprocess.run(["diff", "-u", "--label", "a/" + path, "--label", "b/" + path, "ab/a/" + path, "ab/b/" + path], capture_output=True, text=True).stdout
open(out, "w").write("""Makes Samba look like Windows Server 2022 on the network, and logs connections and RPC calls for HoneyDC.
Applies to Samba, so this file is under Samba's licence: GPL-3.0-or-later.

""" + diff)
