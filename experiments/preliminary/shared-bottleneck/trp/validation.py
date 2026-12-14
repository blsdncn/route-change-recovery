"""Small strict validators shared by the versioned file formats."""

import math
import re


class ValidationError(ValueError):
    """Malformed or incompatible on-disk data."""


def require(condition, path, message):
    if not condition:
        raise ValidationError("{}: {}".format(path, message))


def shape(**fields):
    def validate(value, path):
        require(type(value) is dict and all(type(k) is str for k in value), path, "expected an object")
        missing, extra = fields.keys() - value.keys(), value.keys() - fields.keys()
        require(not (missing or extra), path, "missing {}; unknown {}".format(sorted(missing), sorted(extra)))
        for key, rule in fields.items():
            rule(value[key], path + "." + key)
    return validate


def nullable(rule):
    def validate(value, path):
        if value is not None:
            rule(value, path)
    return validate


def array(rule, minimum=0):
    def validate(value, path):
        require(type(value) is list and len(value) >= minimum, path, "expected array (min {} entries)".format(minimum))
        for i, item in enumerate(value):
            rule(item, "{}[{}]".format(path, i))
    return validate


def mapping(rule):
    def validate(value, path):
        require(type(value) is dict, path, "expected an object")
        for key, item in value.items():
            text(key, path + ".<key>")
            rule(item, path + "." + key)
    return validate


def enum(*choices):
    def validate(value, path):
        require(any(type(value) is type(choice) and value == choice for choice in choices),
                path, "expected one of {!r}, got {!r}".format(choices, value))
    return validate


def integer(minimum=0):
    def validate(value, path):
        require(type(value) is int and value >= minimum, path, "expected integer >= {}".format(minimum))
    return validate


count = integer()
positive_count = integer(1)


def nonnegative(value, path):
    require((type(value) is int or (type(value) is float and math.isfinite(value))) and value >= 0,
            path, "expected a finite nonnegative number")


def positive(value, path):
    nonnegative(value, path)
    require(value > 0, path, "expected a positive number")


def boolean(value, path):
    require(type(value) is bool, path, "expected boolean")


def string(value, path):
    require(type(value) is str and "\x00" not in value, path, "expected a string without NUL")


def text(value, path):
    string(value, path)
    require(bool(value.strip()), path, "expected nonblank text")


def matches(pattern, description):
    regex = re.compile(pattern, re.ASCII)

    def validate(value, path):
        require(type(value) is str and regex.fullmatch(value) is not None, path, "expected " + description)
    return validate


ident = matches(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", "an identifier (1–128 safe characters)")
sha256 = matches(r"[0-9a-f]{64}", "a lowercase SHA-256 digest")
git_commit = matches(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", "a full Git object ID")


def relative_path(value, path):
    text(value, path)
    require("\\" not in value and all(p not in ("", ".", "..") for p in value.split("/")),
            path, "expected a normalized relative POSIX path")


def json_value(value, path):
    if type(value) is dict:
        mapping(json_value)(value, path)
    elif type(value) is list:
        array(json_value)(value, path)
    elif type(value) is str:
        string(value, path)
    elif value is not None and type(value) not in (bool, int):
        require(type(value) is float and math.isfinite(value), path, "expected a finite JSON value")


def ordered(values, path):
    """Compare known timepoints, retaining nulls in the serialized record."""
    known = [value for value in values if value is not None]
    require(known == sorted(known), path, "timepoints out of order")
