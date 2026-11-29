import unittest

from backend.provider_catalog import (
    payment_provider_catalog,
    provider_reference_for_vpa,
    providers_for_domain,
)


class PaymentProviderCatalogTests(unittest.TestCase):
    def test_verified_entries_have_source_records(self):
        catalog = payment_provider_catalog()
        self.assertTrue(catalog["providers"])

        for provider in catalog["providers"]:
            sources = {
                source["id"]
                for source in provider["sources"]
            }
            if provider["status"] == "verified":
                self.assertTrue(sources, provider["id"])
            for entry in provider["official_domains"] + provider["upi_handles"]:
                if entry["status"] == "verified":
                    self.assertTrue(entry["source_ids"], provider["id"])
                    self.assertTrue(
                        set(entry["source_ids"]).issubset(sources),
                        provider["id"],
                    )

    def test_domain_matching_rejects_lookalike_hosts(self):
        catalog = payment_provider_catalog()
        provider = next(
            provider
            for provider in catalog["providers"]
            if provider["status"] == "verified"
            and any(
                domain["status"] == "verified"
                for domain in provider["official_domains"]
            )
        )
        domain = next(
            item["domain"]
            for item in provider["official_domains"]
            if item["status"] == "verified"
        )

        self.assertTrue(providers_for_domain(f"https://subdomain.{domain}/"))
        self.assertEqual(
            providers_for_domain(f"https://{domain}.attacker.invalid/"),
            [],
        )

    def test_new_official_domains_match_without_verifying_candidate_handles(self):
        references = providers_for_domain("https://navi.com/")

        self.assertIn("navi", {reference["id"] for reference in references})
        navi_reference = next(
            reference for reference in references if reference["id"] == "navi"
        )
        self.assertIn("regulatory approval", navi_reference["caveat"])
        self.assertEqual(
            provider_reference_for_vpa("customer@naviaxis")["matches"],
            [],
        )

    def test_unverified_vpa_suffix_candidates_are_not_matched(self):
        catalog = payment_provider_catalog()
        candidates = [
            handle["suffix"]
            for provider in catalog["providers"]
            for handle in provider["upi_handles"]
            if handle["status"] == "unverified"
        ]
        self.assertTrue(candidates)

        for suffix in candidates:
            reference = provider_reference_for_vpa(f"merchant@{suffix}")
            self.assertEqual(reference["matches"], [])
            self.assertIn("does not verify the payee", reference["caveat"])

    def test_unknown_vpa_suffix_has_no_provider_match(self):
        reference = provider_reference_for_vpa("merchant@not-in-directory")

        self.assertEqual(reference["matches"], [])
        self.assertIn("does not verify the payee", reference["caveat"])
