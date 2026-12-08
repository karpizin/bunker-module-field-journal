import unittest
from dataclasses import asdict

from fieldjournal.geo_context import GeoPoint, GeoRegion, GeoTrack, project_region, project_track


class GeoProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.region_payload = {
            "ok": True,
            "result": {
                "count": 2,
                "regions": [
                    {"id": "test-map", "name": "Synthetic", "bounds": [30, 40, 31, 41]},
                    {"id": "other-map", "name": "Unselected"},
                ],
            },
        }
        self.point = {
            "sequence": 0, "latitude": 40.5, "longitude": 30.75,
            "altitude_m": 777, "recorded_at": "2026-11-26T00:00:00Z", "source_id": "private-receiver",
        }

    def region(self, **overrides):
        return project_region(**{
            "envelope": self.region_payload, "picked_id": "test-map", "subject": "alice",
            "geo_subject": "alice", "consent": True, **overrides,
        })

    def track(self, **overrides):
        return project_track(**{
            "requested_id": "track-123", "returned_id": "track-123",
            "subject": "alice", "geo_subject": "alice", "consent": True, **overrides,
        })

    def test_regions_are_selected_and_explicitly_mapped_without_metadata(self) -> None:
        self.assertEqual(
            self.region(region_codes={"test-map": "ZZ-TEST"}), GeoRegion("test-map", "ZZ-TEST", subject="alice"),
        )
        self.assertEqual(asdict(self.region()), {"geo_id": "test-map", "fieldguide_code": None, "subject": "alice"})
        self.assertEqual(
            self.region(region_codes={"test-map": "not-a-region"}), GeoRegion("test-map", None, subject="alice"),
        )
        self.assertIsNone(self.region(picked_id="unknown"))

    def test_region_requires_an_unambiguous_successful_geo_response(self) -> None:
        for envelope in (
            None, {"ok": False}, {"ok": True, "result": {"count": 9, "regions": []}},
            {"ok": True, "result": {"count": 2, "regions": [{"id": "test-map"}, {"id": "test-map"}]}},
        ):
            with self.subTest(envelope=envelope):
                self.assertIsNone(self.region(envelope=envelope))

    def test_missing_consent_or_different_subject_returns_no_geo_data(self) -> None:
        for overrides in ({"consent": False}, {"consent": 1}, {"geo_subject": "bob"}, {"subject": ""}):
            with self.subTest(overrides=overrides):
                self.assertIsNone(self.region(**overrides))
                self.assertIsNone(self.track(**overrides))
        self.assertIsNone(project_track(
            requested_id="track-123", returned_id="track-123", subject="alice", geo_subject="alice",
        ))

    def test_tracks_keep_only_id_and_optionally_one_selected_point(self) -> None:
        self.assertEqual(self.track(), GeoTrack("track-123", subject="alice"))
        projected = self.track(selected_sequence=0, selected_point=self.point)
        self.assertEqual(projected, GeoTrack("track-123", GeoPoint(0, 40.5, 30.75), subject="alice"))
        self.assertEqual(asdict(projected), {
            "track_id": "track-123",
            "subject": "alice",
            "point": {"sequence": 0, "latitude": 40.5, "longitude": 30.75},
        })

    def test_track_identifiers_and_point_coordinates_fail_closed(self) -> None:
        for overrides in (
            {"returned_id": "other"}, {"returned_id": None},
            {"requested_id": "../other", "returned_id": "../other"},
            {"selected_sequence": True, "selected_point": self.point},
            {"selected_sequence": 1, "selected_point": self.point},
            {"selected_sequence": 0},
            {"selected_sequence": 0, "selected_point": {**self.point, "latitude": float("nan")}},
            {"selected_sequence": 0, "selected_point": {**self.point, "longitude": float("inf")}},
            {"selected_sequence": 0, "selected_point": {**self.point, "longitude": 181}},
            {"selected_sequence": 0, "selected_point": {**self.point, "latitude": True}},
        ):
            with self.subTest(overrides=overrides):
                self.assertIsNone(self.track(**overrides))
