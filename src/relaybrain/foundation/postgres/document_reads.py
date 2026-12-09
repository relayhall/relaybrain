"""Capability-mode revalidation of document reads (document door 9.1, slice DD-4; DD-2 review N1).

Direct mode joins every document hit and every document head to its original's row (`d_orig`: not retired, not
paused, not erased, same Compartment). Capability mode, the production path, reads through the bound definers of
0007/0016/0018 (`rb_access.native_head`, `rb_lexical.search_refs`/`search_chunk_refs`, `rb_model.search_projections`),
which know nothing of rb_documents; and DD-4's quarantine is what makes a paused original reachable. So every
capability-mode read that returns document references passes them through `rb_documents.native_readable_refs`
(proposal 0023), bound to the login's (deployment, chain) like every other native capability: a reference of an
original that is retired, paused or erased, or of its derived text, is dropped (a get answers as for an absent
reference). References that do not name a document pass unchanged, and with none of them no statement is run.
"""
import re

DOCUMENT_REF = re.compile(r"^doc/[0-9a-f]{32}(?:\.(?:text|transcript))?\Z")
READABLE_SQL = "SELECT r FROM rb_documents.native_readable_refs(%s,%s,%s) AS r"


def readable_refs(cursor, deployment, chain, refs):
    """`refs` in order, without the document references the database does not admit for reading now."""
    refs = list(refs)
    documents = [r for r in refs if isinstance(r, str) and DOCUMENT_REF.match(r) is not None]
    if not documents:
        return refs
    result = cursor.execute(READABLE_SQL, (deployment, chain, documents))
    rows = (result if result is not None and hasattr(result, "fetchall") else cursor).fetchall()
    admitted = {row["r"] if isinstance(row, dict) else row[0] for row in rows}
    wanted = set(documents)
    return [r for r in refs if r not in wanted or r in admitted]
