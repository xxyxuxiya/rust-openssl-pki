-- 签发模板表
-- 模板以 ASN.1 结构文本（CertTemplate ::= SEQUENCE {...} + value 记法）存入 asn1 列，
-- 由 pki-core 的 template 模块负责编解码。

CREATE TABLE IF NOT EXISTS certificate_template (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    asn1        TEXT NOT NULL,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_certificate_template_name ON certificate_template (name);
