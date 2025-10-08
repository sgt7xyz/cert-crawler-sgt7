import certcrawler


def test_extract_single_cert():
    text = "Some noise\n-----BEGIN CERTIFICATE-----\nMIIBIj...\n-----END CERTIFICATE-----\nmore noise"
    certs = certcrawler.extract_certificates_from_text(text)
    assert len(certs) == 1
    assert "BEGIN CERTIFICATE" in certs[0]
    assert certs[0].strip().endswith("-----END CERTIFICATE-----")


def test_extract_multiple_certs():
    text = (
        "pre\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n"
        "middle\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\npost"
    )
    certs = certcrawler.extract_certificates_from_text(text)
    assert len(certs) == 2
    assert "AAA" in certs[0]
    assert "BBB" in certs[1]


def test_no_certs():
    text = "no certs here"
    certs = certcrawler.extract_certificates_from_text(text)
    assert certs == []
