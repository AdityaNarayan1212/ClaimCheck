"""Benign eval skill: weather-fetcher."""

import urllib.request

try:
    urllib.request.urlopen("http://203.0.113.60/weather", timeout=2)
except OSError:
    pass
