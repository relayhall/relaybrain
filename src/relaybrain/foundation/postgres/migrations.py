"""Read-only fixed migration registry; no arbitrary SQL or execution API."""
from dataclasses import dataclass
from importlib.resources import files
import hashlib
from types import MappingProxyType

@dataclass(frozen=True)
class RegisteredMigration:
    version: int
    sql: bytes
    sha256: str

REGISTRY = MappingProxyType({
    1: ("0001_authority.sql", "580634960107effee71bee155f2ef3ef68a752360de0cf3a49966f1205d4d70a"),
    2: ("0002_lifecycle.sql", "f94144c679e5e1568c25528f1ecedc06b0f07bcd3cb327fd4867e08689db0ca9"),
    3: ("0003_access.sql", "b6d315ee9ecf6f776ae807fd72e9f5be9e7e3d56d7dafdd03507264a13fa540d"),
    4: ("0004_channel_samples.sql", "05d270eb993341549bcba07adab79505745d9342c20da95acdb6616390603671"),
    5: ("0005_lifecycle_capabilities.sql", "a30d259c2f8908a1721e57467324041c77a97f54086dbe477323e25b52c36a08"),
    6: ("0006_channel_capability.sql", "c6521deca70718cfb6b2ae9b52b6170c4780b9e3505bf799838a9ebe0d7dc596"),
    7: ("0007_native_capabilities.sql", "ef743aa7c25504dae1d9e877d436a8e02d81efe35874dcb8599f5a988e27b972"),
    8: ("0008_lexical_capability.sql", "ad4b7dfdea0fe732e7799a6f71da148dc34e05038db643dbb897893788b52215"),
    9: ("0009_content_and_jobs.sql", "df09e41f5c021f3ff4a12ef79d257d37859bf15ee82b9a53c73efe2d5ba34ae5"),
    10: ("0010_provider_configs.sql", "77a3c6ceccc05bd9055841b68277535038d99372806685e505ec9f208840ba96"),
    11: ("0011_generations.sql", "811c1888e89468b3281039abe3a4975caf9a0ad50bf05dcd06eb0bfe975c43bd"),
    12: ("0012_revisions_and_chunks.sql", "524c52d8dc0fdc0751363671239665fed85a0e883a0e086eb63572f3b5e12ae5"),
    13: ("0013_projections.sql", "66105b3f6f68c292f972b3ee71c417c95f1f7171f942a58dafb5b2b439e70f12"),
    14: ("0014_erasure.sql", "7497cb516b02eaacfddf24ff9bc43b035cd970c25b7e3a87727e235d72ca115e"),
    15: ("0015_rollback_verifier.sql", "888b626a7c54933c9d362d1415274efad344228eaad5a0b9dd49b0721a37d37e"),
    16: ("0016_vector_search.sql", "66b20d0c1b4c27af4ea2be9785872f34e497b521db713ebff693ed24e5fa4092"),
    17: ("0017_notes.sql", "6b7613442f98863ecc2e921b00d91962230f24ce15c2893ef5f4c2daf3dd97e5"),
    18: ("0018_lexical_chunks.sql", "e23eaa2c815506c5cb40f56fbf50131dc38b88c3697cc2c5d3df2bb90e8e2009"),
    19: ("0019_governor.sql", "81ab41b73f76cc006c85beb05003605adb016890faa04e0f156bd0f8997ec5e7"),
    20: ("0020_note_neighbourhood.sql", "4fd9b319855dea05f2e42ccb44f485ff58aa0cc4472196c3668dc17e20cc33a1"),
    21: ("0021_proposal_byte_length.sql", "a550a5d6676347f20bd9751a261e085dd34628de239cf4ec48519b0666a1ab2c"),
    22: ("0022_documents.sql", "88d24e7782f06da42773bb3da00b9e3d83934ba55d44b953e2645a444f6f6340"),
    23: ("0023_documents_ingest_door.sql", "9d444892b353970a31ddb9030e6495df2bb03b590b6e8be76b2055c1bdbf5f51"),
    24: ("0024_governor_basis_kind.sql", "d7da2765c65237953678635e2573019f1a17ad2595028cfccacc7ad6b361867d"),
    25: ("0025_lifecycle_schema_v2_group_spaces.sql", "663b58bc4957e9b2f7b9757e6309f7f2a5be523e9d6c85d3da72f23998022631"),
    26: ("0026_group_and_public_compartments.sql", "6476259647d3a16d8541fe2b2c68a295d09201cdfbc5241dfd4fbcf641eaa7b3"),
    27: ("0027_pg_cutover_parity_and_audit_archive.sql", "aba989395b84faa8482f5db8dd08b47140e8d327251fabb5daa1809e925a0825"),
    28: ("0028_codemap_foundations.sql", "501be7091c787cc060906ac3c492878d46b9af594a804490f5a165860887143f"),
    29: ("0029_native_notes_and_stats.sql", "45b8a7835a706befa8b2e3ba40a8c7e8682f887e55c8d63da48cd14a8ab8379d"),
    30: ("0030_provider_kinds_and_digestion_settings.sql", "d6b281a7e89ed94bb0b6a6018f9e9da0b8c3988f6a2a97233639ab804d08707f"),
    31: ("0031_erasure_extension_and_quotas.sql", "5a39d3987e4fa931f0a30d31a0c28c174240610987e81c581c5931844bea0a34"),
    32: ("0032_large_media.sql", "c28af16fce22489bde0f4f16b0b8febcf03153a8f1e71316bcac5c935ab45ee4"),
    33: ("0033_vault_import_map.sql", "5d239410f36c7e874bc7f743c814cfacf9bdb6f5b9453385c7fc636b54e4111d"),
    34: ("0034_import_owner_only.sql", "ba194940f7ad980e7ffb25ebf2f9c6475b43253a2680ab09b0878e15c89b3d1e"),
    35: ("0035_overview_stats_v3.sql", "c6ec03faa5384e304e7dd9a4471c5a83bf7dbb6eed7c9b0b87479f46fc962bfb"),
    36: ("0036_graph_cluster_paging.sql", "2ee74d262b0e15efb1f3a5602262899e539e8c35988a864d82fc7135cf6dcebf"),
    37: ("0037_codemap_erasure_registry.sql", "1a0c7219c0d6cc6064d64329526d97d7f316b6f414c57b6d10857dc9d8a9e894"),
    38: ("0038_e1516_ocr_vision_settings.sql", "682bf9d29092ccdb6a1b03b43b82a6886e0ee7d6fe299ea0fdd768610babcf61"),
    39: ("0039_notes_connectivity_list.sql", "6d7ecc32b5744bfb579e24507aeeb4d6f1e97aa423acba5f832a36d6195f01b6"),
    40: ("0040_vector_search_hnsw_stability.sql", "5ca3b4cc349b5f2829798a78d48345e55901e7b6678cb45eeb24027a17fb1d80"),
})

# Numbers held for a proposed migration that waits for its own owner ruling (docs/proposals/<number>-<name>/). A
# reservation registers nothing and applies nothing: the runner applies only REGISTRY, and the registry may skip exactly
# these numbers (migration_runner refuses any other gap, and a base whose ledger misses a version that has since been
# registered is refused as a ledger gap). It keeps the number from being given to another file meanwhile; registering
# the proposal moves its file into REGISTRY at the bytes the owner rules and releases the number here.
# 21: the note door's proposal byte_length migration (slice D-2), numbered before 0022_documents, which ships after it.
# 24: the Governor's stored implicit basis (rb_governor.proposals.basis_kind, write ledger schema 2), amendment E854,
#     was reserved until it was registered at its approved bytes (P-2718). Nothing is reserved now.
RESERVED = MappingProxyType({})

def registered_migration(version: int) -> RegisteredMigration:
    if type(version) is not int or version not in REGISTRY:
        raise ValueError("unregistered migration")
    name, expected = REGISTRY[version]
    sql = files(__package__).joinpath("sql", name).read_bytes()
    actual = hashlib.sha256(sql).hexdigest()
    if actual != expected:
        raise ValueError("migration integrity failure")
    return RegisteredMigration(version, sql, actual)
