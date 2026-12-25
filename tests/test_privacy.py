"""The privacy score must not promise more than is true."""

from __future__ import annotations

import unittest

from tests.test_connection import ConnectionCase
from zeroleak.system import identity
from zeroleak.system.identity import Place


class PlaceTest(unittest.TestCase):
    """These functions ask Windows itself."""

    def test_countries(self) -> None:
        expected = {"DE": 94, "dk": 61, "US": 244, "IR": 116, "NL": 176}
        self.assertEqual({code: identity.geo_id_of(code) for code in expected}, expected)
        self.assertEqual([identity.geo_id_of(code) for code in ("", "XX", "ZZ", "150", "EU", "D")], [0] * 6)

    def test_time_zones(self) -> None:
        zones = {"Europe/Berlin": "W. Europe Standard Time", "Asia/Qatar": "Arab Standard Time", "Asia/Tehran": "Iran Standard Time"}
        self.assertEqual({zone: identity.windows_zone_of(zone) for zone in zones}, zones)
        self.assertEqual((identity.windows_zone_of(""), identity.windows_zone_of("Mars/Base")), ("", ""))

    def test_unknown_parts_get_neutral_values(self) -> None:
        self.assertEqual(identity.place_of({}), Place("UTC", 244, "United States"))
        self.assertEqual(identity.place_of({"timezone": "Europe/Berlin"}), Place("W. Europe Standard Time", 244, "United States"))
        self.assertEqual(identity.place_of({"country_code": "FR", "country": "France"}), Place("UTC", 84, "France"))


class ScoreTest(ConnectionCase):
    def score(self) -> tuple[int, dict[str, bool]]:
        self.app.privacy.scan()
        result = self.app.privacy.last
        self.assertEqual(sum(check["points"] for check in result["checks"]), 100)
        return result["score"], {check["title"]: check["passed"] for check in result["checks"]}

    def test_without_vpn(self) -> None:
        score, checks = self.score()
        self.assertEqual(score, 0)
        self.assertFalse(any(checks.values()))

    def test_direct_websites_cost_points(self) -> None:
        self.connect()
        self.assertEqual(self.score()[0], 90)
        self.assertFalse(self.score()[1]["Direct routes"])
        self.app.settings.update({"smart_iran_bypass": False})
        self.assertEqual(self.score()[0], 100)
        self.app.routing.add_target("example.org")
        self.assertEqual(self.score()[0], 90)
        self.app.settings.update({"guardian": True})
        self.assertTrue(self.score()[1]["Direct routes"], "Guardian pauses the list")

    def test_time_zone_has_to_fit_the_exit(self) -> None:
        self.app.settings.update({"full_os_spoof": False, "smart_iran_bypass": False})
        self.windows.state.update(timezone="W. Europe Standard Time", geo_id=94, geo_name="Germany", culture="de-DE", location_status="Stopped")
        self.connect()  # the exit is in New York
        score, checks = self.score()
        self.assertEqual((checks["Time zone"], checks["Home region"], checks["Format and location sensor"]), (False, False, True))
        self.assertEqual(score, 85)

    def test_restricted_exit(self) -> None:
        self.windows.exit.update(country="Iran", country_code="IR", timezone="Asia/Tehran")
        self.connect()
        checks = self.score()[1]
        self.assertEqual([checks[name] for name in ("Exit address", "Time zone", "Home region")], [False] * 3)


if __name__ == "__main__":
    unittest.main()
