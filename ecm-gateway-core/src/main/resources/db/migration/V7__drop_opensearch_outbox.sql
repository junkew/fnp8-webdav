-- Remove gateway-side OpenSearch outbox table: full-text indexing is handled exclusively
-- by IBM FileNet P8 Content Platform Engine (CPE) native CBR.
DROP TABLE IF EXISTS ecm_search_outbox;
