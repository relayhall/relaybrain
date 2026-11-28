"""A publication in its own process, for the SIGKILL drill of tests/test_ingest_live.py (killed inside the write).

    python ingest_child.py <spec.json>

The spec file (a temporary file the test writes, mode 0600, for a disposable database) names the ingest login's DSN, a file
to write its pid to, a file to create once the write transaction has written the CAS file, the deployment, the CAS and blob
directories and the document. The child then waits inside the open transaction until it is killed. Nothing here is a
real credential."""
import json
import os
import sys
import time

import psycopg

from relaybrain.foundation import blobstore
from relaybrain.foundation.embedder import EMBEDDINGGEMMA2
from relaybrain.foundation.postgres import publication, reembedding


def main(path):
    with open(path, encoding='utf-8') as handle:
        spec = json.load(handle)
    with open(spec['pidfile'], 'w', encoding='utf-8') as handle:      # the test kills this process by this pid
        handle.write(str(os.getpid()))

    def hold(outcome):                                                 # inside the write transaction, after every write
        with open(spec['readyfile'], 'w', encoding='utf-8') as handle:
            handle.write(outcome.created_file or '')
        time.sleep(120)                                                # killed here, the transaction still open

    writer = blobstore.CasWriter(spec['cas'])
    pipe = publication.Pipeline(psycopg.connect(spec['dsn']), spec['deployment'],
                                cas_writer=writer, blobs=reembedding.CasBlobs(writer),
                                templates=EMBEDDINGGEMMA2, resolve_secret=lambda ref: None, fault=hold)
    document = publication.Document(spec['ref'], spec['compartment'], 'Killed', 'relayhall:report', 'text/markdown',
                                    spec['text'].encode('utf-8'))
    pipe.publish(document)


if __name__ == '__main__':
    main(sys.argv[1])
