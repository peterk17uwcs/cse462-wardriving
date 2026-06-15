#!/usr/bin/env python3
"""Merge WiFi sniffer CSV with phone GPX track by timestamp."""
import sys
import gpxpy
import pandas as pd
from datetime import timezone

if len(sys.argv) != 3:
    print("Usage: python merge_logs.py <wifi.csv> <track.gpx>")
    sys.exit(1)

wifi_path, gpx_path = sys.argv[1], sys.argv[2]

# Load GPX
with open(gpx_path) as f:
    gpx = gpxpy.parse(f)

points = []
for track in gpx.tracks:
    for seg in track.segments:
        for pt in seg.points:
            points.append({
                'timestamp': pt.time,
                'lat': pt.latitude,
                'lon': pt.longitude,
                'ele': pt.elevation,
            })
gps = pd.DataFrame(points)
gps['timestamp'] = pd.to_datetime(gps['timestamp'], utc=True)
print(f"Loaded {len(gps)} GPS points from {gpx_path}")
print(f"  GPS time range: {gps['timestamp'].min()} to {gps['timestamp'].max()}")

# Load WiFi CSV
wifi = pd.read_csv(wifi_path)
wifi['timestamp'] = pd.to_datetime(wifi['wall_time_utc'], utc=True)
print(f"Loaded {len(wifi)} WiFi frames from {wifi_path}")
print(f"  WiFi time range: {wifi['timestamp'].min()} to {wifi['timestamp'].max()}")

# Merge by nearest timestamp
gps = gps.sort_values('timestamp')
wifi = wifi.sort_values('timestamp')

merged = pd.merge_asof(
    wifi, gps,
    on='timestamp',
    direction='nearest',
    tolerance=pd.Timedelta('30s')   # GPS only logs every 5-15 sec, so be generous
)

before_drop = len(merged)
merged = merged.dropna(subset=['lat', 'lon'])
print(f"\nMerged: {len(merged)}/{before_drop} WiFi frames matched to a GPS point")
print(f"  ({before_drop - len(merged)} frames outside the GPS time window were dropped)")

# Save merged result
out_path = wifi_path.replace('.csv', '_merged.csv')
merged.to_csv(out_path, index=False)
print(f"\nWrote {out_path}")

# Summary stats
print(f"\nUnique BSSIDs: {merged['bssid'].nunique()}")
print(f"Unique SSIDs (non-empty): {merged[merged['ssid'] != '\"\"']['ssid'].nunique()}")
print(f"Channels covered: {sorted(merged['channel'].unique())}")
print(f"\nTop 5 strongest APs (by max RSSI):")
top = merged.loc[merged.groupby('bssid')['rssi_dBm'].idxmax()].nlargest(5, 'rssi_dBm')
print(top[['bssid', 'ssid', 'rssi_dBm', 'channel', 'lat', 'lon']].to_string(index=False))