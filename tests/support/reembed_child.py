"""A catch-up in its own process, for the crash drill of tests/test_reembedding_live.py (killed with SIGKILL mid-run).

    python reembed_child.py <spec.json>

The spec file (a temporary file the test writes, mode 0600, for a disposable database) names the ingest login's DSN, a file to write its pid to, the
generation, the CA file of the stub server, the blob directory and the texts of the chunks. Nothing here is a real credential."""
import json
import os
import sys

import psycopg

from relaybrain.foundation.blobstore import CasWriter
from relaybrain.foundation.embedder import EMBEDDINGGEMMA2, tls_context
from relaybrain.foundation.postgres import reembedding


class Reader:
    def __init__(self, texts):
        self.texts = texts

    def read(self, deployment_id, chunk):
        return self.texts['%s/%d' % (chunk.revision_id, chunk.ordinal)]


def main(path):
    with open(path, encoding='utf-8') as handle:
        spec = json.load(handle)
    with open(spec['pidfile'], 'w', encoding='utf-8') as handle:      # the test kills this process by this pid
        handle.write(str(os.getpid()))
    connection = psycopg.connect(spec['dsn'])
    writer = CasWriter(spec['blobs'])
    run = reembedding.Reembedding(
        connection, spec['deployment'], spec['generation'], templates=EMBEDDINGGEMMA2, resolve_secret=lambda ref: spec['token'],
        reader=Reader(spec['texts']), blobs=reembedding.CasBlobs(writer), cas_writer=writer,
        context=tls_context(ca_file=spec['ca']), batch_size=spec['batch'])
    print('ready', flush=True)
    run.run()
    print('done', flush=True)


if __name__ == '__main__':
    main(sys.argv[1])
