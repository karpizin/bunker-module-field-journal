"""Minimize authorized Geo API data without contacting Geo from FieldGuide."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

REGION_RE = re.compile(r"[A-Z]{2}-[A-Z0-9]{2,8}\Z")


_GEO_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_MAX_TRACK_POINTS = 250_000


@dataclass(frozen=True)
class GeoRegion:
    geo_id: str
    fieldguide_code: str | None
    subject: str = field(kw_only=True, repr=False)


@dataclass(frozen=True)
class GeoPoint:
    sequence: int
    latitude: float
    longitude: float


@dataclass(frozen=True)
class GeoTrack:
    track_id: str
    point: GeoPoint | None = None
    subject: str = field(kw_only=True, repr=False)


@dataclass(frozen=True)
class ObservationGeo:
    region_id: str | None
    fieldguide_region: str | None
    track_id: str | None
    point_sequence: int | None
    latitude: float | None
    longitude: float | None


def _authorized(subject: str, geo_subject: str, consent: bool) -> bool:
    return (
        consent is True and type(subject) is str and 1 <= len(subject) <= 255
        and all(character.isprintable() and not character.isspace() for character in subject)
        and type(geo_subject) is str and subject == geo_subject
    )


def _id(value: object) -> bool:
    return type(value) is str and _GEO_ID.fullmatch(value) is not None


def project_region(
    envelope: Mapping[str, object] | None, *, picked_id: str, subject: str, geo_subject: str,
    consent: bool = False, region_codes: Mapping[str, str] | None = None,
) -> GeoRegion | None:
    """Project one region from the authenticated Geo list_regions tool response."""
    if not _authorized(subject, geo_subject, consent) or not _id(picked_id):
        return None
    if not isinstance(envelope, Mapping) or envelope.get("ok") is not True:
        return None
    result = envelope.get("result")
    if not isinstance(result, Mapping):
        return None
    regions = result.get("regions")
    count = result.get("count")
    if not isinstance(regions, list) or type(count) is not int or count != len(regions):
        return None
    if sum(isinstance(region, Mapping) and region.get("id") == picked_id for region in regions) != 1:
        return None
    code = region_codes.get(picked_id) if isinstance(region_codes, Mapping) else None
    return GeoRegion(picked_id, code if type(code) is str and REGION_RE.fullmatch(code) else None, subject=subject)


def project_track(
    *, requested_id: str, returned_id: str | None, subject: str, geo_subject: str,
    consent: bool = False, selected_sequence: int | None = None,
    selected_point: Mapping[str, object] | None = None,
) -> GeoTrack | None:
    """Project the track header and optional chosen point from the same Geo response.

    The trusted caller supplies authenticated subjects and selects the point
    from the authorized track response. FieldGuide accepts no track arrays.
    """
    if not _authorized(subject, geo_subject, consent):
        return None
    if not _id(requested_id) or not _id(returned_id) or requested_id != returned_id:
        return None
    if selected_sequence is None and selected_point is None:
        return GeoTrack(requested_id, subject=subject)
    if type(selected_sequence) is not int or not 0 <= selected_sequence < _MAX_TRACK_POINTS:
        return None
    if not isinstance(selected_point, Mapping) or type(selected_point.get("sequence")) is not int:
        return None
    if selected_point["sequence"] != selected_sequence:
        return None
    latitude = selected_point.get("latitude")
    longitude = selected_point.get("longitude")
    if type(latitude) not in (int, float) or not -90 <= latitude <= 90:
        return None
    if type(longitude) not in (int, float) or not -180 <= longitude <= 180:
        return None
    return GeoTrack(requested_id, GeoPoint(selected_sequence, float(latitude), float(longitude)), subject=subject)


def observation_geo(owner: str, region: GeoRegion | None, track: GeoTrack | None) -> ObservationGeo:
    """Convert consented projections to the minimal persistent shape."""
    if region is None and track is None:
        raise ValueError("no Geo context to bind")
    if region is not None and (
        type(region) is not GeoRegion or not _authorized(owner, region.subject, True)
        or not _id(region.geo_id) or (
            region.fieldguide_code is not None and (
                type(region.fieldguide_code) is not str or not REGION_RE.fullmatch(region.fieldguide_code)
            )
        )
    ):
        raise ValueError("invalid or unauthorized Geo region")
    point = None
    if track is not None:
        if type(track) is not GeoTrack or not _authorized(owner, track.subject, True) or not _id(track.track_id):
            raise ValueError("invalid or unauthorized Geo track")
        point = track.point
        if point is not None and (
            type(point) is not GeoPoint or type(point.sequence) is not int
            or not 0 <= point.sequence < _MAX_TRACK_POINTS
            or type(point.latitude) not in (int, float) or not -90 <= point.latitude <= 90
            or type(point.longitude) not in (int, float) or not -180 <= point.longitude <= 180
        ):
            raise ValueError("invalid Geo point")
    return ObservationGeo(
        region.geo_id if region else None,
        region.fieldguide_code if region else None,
        track.track_id if track else None,
        point.sequence if point else None,
        point.latitude if point else None,
        point.longitude if point else None,
    )
