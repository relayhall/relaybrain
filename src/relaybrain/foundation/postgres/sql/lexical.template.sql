-- Unregistered owner-fixture template. No migration number or runtime grant.
CREATE SCHEMA rb_lexical;
REVOKE ALL ON SCHEMA rb_lexical FROM PUBLIC;
CREATE TABLE rb_lexical.entries(
 deployment_id uuid NOT NULL REFERENCES rb_authority.deployments(id),
 ref text NOT NULL CHECK(length(ref) BETWEEN 1 AND 512 AND ref COLLATE "C" ~ '^[ -;=?-_a-~]+$'),
 publication_version bigint NOT NULL CHECK(publication_version>0),
 content_sha256 text NOT NULL CHECK(content_sha256 ~ '^[0-9a-f]{64}$'),
 search_config text NOT NULL CHECK(search_config='simple'),
 projection_version integer NOT NULL CHECK(projection_version=1),
 lexemes tsvector NOT NULL,
 PRIMARY KEY(deployment_id,ref,publication_version,content_sha256)
);
CREATE INDEX lexical_entries_terms ON rb_lexical.entries USING GIN(lexemes);
REVOKE ALL ON rb_lexical.entries FROM PUBLIC;
