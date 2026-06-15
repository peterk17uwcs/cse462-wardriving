#!/usr/bin/env python3
import sys
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import folium
from folium.plugins import HeatMap, MarkerCluster
from collections import Counter

if len(sys.argv) != 2:
    print("Usage: python analyze_walk.py <merged.csv>")
    sys.exit(1)

infile = sys.argv[1]
df = pd.read_csv(infile)
df = df.dropna(subset=['lat', 'lon'])
print(f"Loaded {len(df)} merged frames from {infile}")

# Clean up SSID: strip quotes if present, mark blank ones
df['ssid_clean'] = df['ssid'].fillna('').astype(str).str.strip('"')
df['has_ssid'] = df['ssid_clean'].str.len() > 0

# Frame subtypes (802.11 management frame subtypes we capture)
SUBTYPE_NAMES = {
    0: 'assoc_request', 1: 'assoc_response',
    2: 'reassoc_request', 3: 'reassoc_response',
    4: 'probe_request', 5: 'probe_response',
    8: 'beacon', 9: 'atim',
    10: 'disassoc', 11: 'auth', 12: 'deauth', 13: 'action',
}
df['subtype_name'] = df['subtype'].map(SUBTYPE_NAMES).fillna('other')

# Randomized MAC detection
def is_randomized_mac(bssid):
    try:
        first_byte = int(bssid.split(':')[0], 16)
        return bool(first_byte & 0x02)
    except (ValueError, AttributeError, IndexError):
        return False
df['mac_is_randomized'] = df['bssid'].apply(is_randomized_mac)


beacons = df[df['subtype'] == 8].copy()
probes = df[df['subtype'] == 4].copy()

print(f"  → {beacons['bssid'].nunique():,} unique APs (BSSIDs seen in beacon frames)")
print(f"  → {probes['bssid'].nunique():,} unique probing devices")

# UW infrastructure detection 
UW_OUI_PREFIXES = (
    'ac:23:16', 'a8:f7:d9',  # Juniper Mist
    '70:90:41',              # Extreme Networks
    '48:2f:6b', '48:4a:e9', 'a8:3a:79', 'fc:7f:f1',
    '1c:28:af', '7c:57:3c', 'dc:10:57',  # Aruba/HPE
)
UW_SSID_KEYWORDS = [
    'University of Washington', 'eduroam', 'UW MPSK', 'Husky Guest',
    'UWMed', 'ACL_Office', 'Afar', 'wifi_down_under', 'ACCO_',
    'Synergies', 'SPACE-wifi', 'University Book Store', 'dxmobile',
    'VMI IR', 'UW-',
]
uw_by_oui = df['bssid'].str.startswith(UW_OUI_PREFIXES)
uw_by_ssid = df['ssid_clean'].str.contains('|'.join(UW_SSID_KEYWORDS),
                                            na=False, regex=True)
uw_bssids = set(df[uw_by_oui | uw_by_ssid]['bssid'])
df['is_uw_ap'] = df['bssid'].isin(uw_bssids)
beacons['is_uw_ap'] = beacons['bssid'].isin(uw_bssids)
print(f"  → {len(uw_bssids):,} BSSIDs classified as UW infrastructure")


# Figure 1: Channel occupancy — REAL APs only (from beacons)
print("\n[1/7] Generating channel occupancy chart (beacons only)...")

ap_channels = beacons.drop_duplicates(subset=['bssid']).groupby('channel').size()
all_channels = pd.Series(0, index=range(1, 12))
ap_channels = ap_channels.reindex(all_channels.index, fill_value=0)

fig, ax = plt.subplots(figsize=(10, 5))
colors = ['#4B2E83' if c in (1, 6, 11) else '#B7A57A' for c in ap_channels.index]
ax.bar(ap_channels.index, ap_channels.values, color=colors, edgecolor='black')
ax.set_xlabel('WiFi Channel (2.4 GHz)')
ax.set_ylabel('Number of unique APs detected (via beacon)')
ax.set_title('WiFi Channel Occupancy — UW Campus Wardriving Survey\n')
ax.set_xticks(range(1, 12))
ax.grid(axis='y', alpha=0.3)
plt.tight_layout()
plt.savefig('channel_occupancy.png', dpi=150)
plt.close()
print(f"  → channel_occupancy.png")

# Figure 2: RSSI distribution — REAL APs only
print("[2/7] Generating RSSI distribution (APs only)...")

ap_max_rssi = beacons.groupby('bssid')['rssi_dBm'].max()

fig, ax = plt.subplots(figsize=(10, 5))
ax.hist(ap_max_rssi, bins=range(-100, -10, 3), color='#1f77b4',
        edgecolor='black')
ax.axvline(-60, color='green', linestyle='--', alpha=0.7,
           label='Strong (≥-60 dBm)')
ax.axvline(-75, color='orange', linestyle='--', alpha=0.7,
           label='Medium (-60 to -75)')
ax.axvline(-90, color='red', linestyle='--', alpha=0.7,
           label='Weak (≤-90 dBm)')
ax.set_xlabel('Peak RSSI (dBm)')
ax.set_ylabel('Number of unique APs')
ax.set_title(f'Signal Strength Distribution — {len(ap_max_rssi):,} unique APs '
             f'(beacon-derived)')
ax.legend()
ax.grid(axis='y', alpha=0.3)
plt.tight_layout()
plt.savefig('rssi_distribution.png', dpi=150)
plt.close()
print(f"  → rssi_distribution.png")

# Figure 3: Vendor breakdown via MAC OUI — APs only
print("[3/7] Generating vendor breakdown (APs only)...")

KNOWN_OUIS = {
    # UW infrastructure (multi-vendor)
    'ac:23:16': 'Juniper Mist (UW)',
    'a8:f7:d9': 'Juniper Mist (UW)',
    '70:90:41': 'Extreme Networks (UW)',
    '48:2f:6b': 'Aruba/HPE (UW)',
    '48:4a:e9': 'Aruba/HPE (UW)',
    'a8:3a:79': 'Aruba/HPE (UW)',
    'fc:7f:f1': 'Aruba/HPE (UW)',
    '1c:28:af': 'Aruba/HPE (UW)',
    '7c:57:3c': 'Aruba/HPE (UW)',
    'dc:10:57': 'Aruba/HPE (UW)',
    # Consumer/residential
    '9c:d3:6d': 'NETGEAR',
    'cc:40:d0': 'TP-Link',
    'a4:11:62': 'NETGEAR',
    '10:9f:a9': 'Samsung',
    '18:d6:c7': 'ASUSTek',
    'b8:27:eb': 'Raspberry Pi Foundation',
    '90:a7:c1': 'Apple',
    '9c:3d:cf': 'NETGEAR',
    'e0:3f:49': 'Hewlett Packard',
    '8c:3b:4a': 'Espressif',
    '6c:7e:67': 'Cisco',
}

def vendor_lookup(bssid):
    if not isinstance(bssid, str):
        return 'Unknown'
    oui = bssid[:8].lower()
    if oui in KNOWN_OUIS:
        return KNOWN_OUIS[oui]
    if is_randomized_mac(bssid):
        return 'Locally-Administered (randomized)'
    return 'Other / Unknown OUI'

ap_unique = beacons.drop_duplicates(subset=['bssid']).copy()
ap_unique['vendor'] = ap_unique['bssid'].apply(vendor_lookup)

# For APs classified as UW by SSID but with a randomized/unknown OUI,
# reclassify them under a special UW-virtual category for honest accounting
ap_unique.loc[
    ap_unique['bssid'].isin(uw_bssids) &
    ap_unique['vendor'].isin(['Locally-Administered (randomized)', 'Other / Unknown OUI']),
    'vendor'
] = 'UW (virtual / locally-admin BSSID)'

vendor_counts = ap_unique['vendor'].value_counts().head(12)

fig, ax = plt.subplots(figsize=(10, 6))
colors_v = ['#4B2E83' if 'UW' in v else '#B7A57A' for v in vendor_counts.index]
vendor_counts.plot(kind='barh', ax=ax, color=colors_v, edgecolor='black')
ax.invert_yaxis()
ax.set_xlabel('Number of unique APs')
ax.set_title(f'Top Manufacturers by MAC OUI — APs only ({len(ap_unique):,} APs)\n')
ax.grid(axis='x', alpha=0.3)
plt.tight_layout()
plt.savefig('vendor_breakdown.png', dpi=150)
plt.close()
print(f"  → vendor_breakdown.png")


# Figure 4: Frame subtype breakdown
print("[4/7] Generating frame subtype breakdown...")

subtype_counts = df['subtype_name'].value_counts()
fig, ax = plt.subplots(figsize=(10, 5))
subtype_counts.plot(kind='bar', ax=ax, color='#4B2E83', edgecolor='black')
ax.set_xlabel('802.11 management frame subtype')
ax.set_ylabel('Number of frames captured')
ax.set_title(f'Frame Type Distribution — {len(df):,} total frames')
plt.xticks(rotation=30, ha='right')
ax.grid(axis='y', alpha=0.3)
plt.tight_layout()
plt.savefig('subtype_breakdown.png', dpi=150)
plt.close()
print(f"  → subtype_breakdown.png")


# Figure 5: MAC randomization in probe requests
print("[5/7] Generating MAC randomization analysis...")

unique_probe_macs = probes.drop_duplicates(subset=['bssid']).copy()
unique_probe_macs['mac_is_randomized'] = unique_probe_macs['bssid'].apply(is_randomized_mac)
randomized_count = int(unique_probe_macs['mac_is_randomized'].sum())
real_count = len(unique_probe_macs) - randomized_count

fig, ax = plt.subplots(figsize=(8, 5))
ax.bar(
    ['Randomized\n(locally-admin bit set)', 'Real\n(globally-unique OUI)'],
    [randomized_count, real_count],
    color=['#4B2E83', '#B7A57A',], edgecolor='black',
)
ax.set_ylabel('Number of unique device MACs in probe requests')
ax.set_title(
    f'MAC Randomization in Device Probe Requests\n'
    f'{randomized_count + real_count:,} unique devices, '
    f'{randomized_count / max(1, randomized_count + real_count) * 100:.1f}% randomized'
)
ax.grid(axis='y', alpha=0.3)
plt.tight_layout()
plt.savefig('mac_randomization.png', dpi=150)
plt.close()
print(f"  → mac_randomization.png")


# Privacy leak: SSIDs that devices probed for
print("[6/7] Extracting probe-request SSID leaks...")

leaked = probes[probes['has_ssid']]['ssid_clean']
leak_counts = Counter(leaked)
top_leaks = leak_counts.most_common(30)

with open('leaked_ssids.txt', 'w') as f:
    f.write("# SSIDs leaked from device probe requests\n")
    f.write(f"# Total probe requests captured:     {len(probes):,}\n")
    f.write(f"# Probes containing an SSID:         {len(leaked):,}\n")
    f.write(f"# Unique leaked SSIDs:               {len(leak_counts):,}\n")
    f.write(f"# Note: counts represent total leak events, not unique devices.\n")
    f.write(f"# A single device may leak the same SSID many times.\n\n")
    f.write(f"{'count':>6}  ssid\n")
    f.write(f"{'-'*6}  {'-'*40}\n")
    for ssid, count in top_leaks:
        f.write(f"{count:>6}  {ssid}\n")
print(f"  → leaked_ssids.txt ({len(leak_counts)} unique leaked SSIDs)")


# Map 1: UW infrastructure vs everyone else (BEACONS only)
print("[7/7] Generating filtered maps (using beacons for real APs)...")
center = [df['lat'].median(), df['lon'].median()]

uw = beacons[beacons['is_uw_ap']]
other = beacons[~beacons['is_uw_ap']]

m = folium.Map(location=center, zoom_start=17, tiles=None)
folium.TileLayer('CartoDB positron', name='Light', control=True).add_to(m)
folium.TileLayer('CartoDB dark_matter', name='Dark', control=True).add_to(m)
folium.TileLayer(
    tiles='https://server.arcgisonline.com/ArcGIS/rest/services/'
          'World_Imagery/MapServer/tile/{z}/{y}/{x}',
    attr='Esri', name='Satellite', control=True,
).add_to(m)

HeatMap(
    [[r['lat'], r['lon']] for _, r in uw.iterrows()],
    name=f'UW infrastructure ({uw["bssid"].nunique():,} APs)',
    radius=18,
    gradient={0.4: 'blue', 0.65: 'cyan', 1.0: 'lime'},
).add_to(m)

HeatMap(
    [[r['lat'], r['lon']] for _, r in other.iterrows()],
    name=f'Non-UW APs ({other["bssid"].nunique():,} APs)',
    radius=18,
    gradient={0.4: 'purple', 0.65: 'red', 1.0: 'orange'},
).add_to(m)

folium.LayerControl(collapsed=False).add_to(m)
m.save('uw_vs_other_map.html')
print(f"  → uw_vs_other_map.html")

# Map 2: Signal-strength-weighted heatmap
m = folium.Map(location=center, zoom_start=17, tiles=None)
folium.TileLayer('CartoDB dark_matter', name='Dark', control=True).add_to(m)
folium.TileLayer('CartoDB positron', name='Light', control=True).add_to(m)
folium.TileLayer(
    tiles='https://server.arcgisonline.com/ArcGIS/rest/services/'
          'World_Imagery/MapServer/tile/{z}/{y}/{x}',
    attr='Esri', name='Satellite', control=True,
).add_to(m)

beacons['signal_weight'] = (beacons['rssi_dBm'] + 100).clip(lower=0) / 70.0
heat_weighted = [[r['lat'], r['lon'], r['signal_weight']]
                 for _, r in beacons.iterrows()]
HeatMap(heat_weighted, name='Signal-strength heatmap (APs)', radius=20).add_to(m)

folium.LayerControl(collapsed=False).add_to(m)
m.save('signal_weighted_map.html')
print(f"  → signal_weighted_map.html")

# Summary statistics
print("\n[stats] Generating summary statistics...")

# All AP counts are now consistent: beacon-derived
ap_total = beacons['bssid'].nunique()
uw_ap_count = uw['bssid'].nunique()
non_uw_ap_count = other['bssid'].nunique()

with open('summary_stats.txt', 'w') as f:
    f.write("=" * 60 + "\n")
    f.write("WARDRIVING SURVEY SUMMARY STATISTICS\n")
    f.write("=" * 60 + "\n\n")
    f.write(f"Source file: {infile}\n\n")
    
    f.write("--- Raw capture totals ---\n")
    f.write(f"Total frames captured:                  {len(df):,}\n")
    f.write(f"Unique transmitter MACs (BSSIDs):       {df['bssid'].nunique():,}\n")
    f.write(f"  Note: includes both APs and client devices.\n\n")
    
    f.write("--- APs (from beacon frames) ---\n")
    f.write(f"Total beacon frames:                    {len(beacons):,}\n")
    f.write(f"Unique APs (beacon-derived):            {ap_total:,}\n")
    f.write(f"  UW-affiliated APs:                    {uw_ap_count:,} "
            f"({uw_ap_count/max(1,ap_total)*100:.1f}%)\n")
    f.write(f"  Non-UW APs:                           {non_uw_ap_count:,} "
            f"({non_uw_ap_count/max(1,ap_total)*100:.1f}%)\n")
    f.write(f"Unique non-empty SSIDs (from APs):      "
            f"{beacons[beacons['has_ssid']]['ssid_clean'].nunique():,}\n")
    f.write(f"Channels covered:                       "
            f"{sorted(int(c) for c in beacons['channel'].unique())}\n\n")
    
    f.write("--- Client devices (from probe requests) ---\n")
    f.write(f"Total probe requests:                   {len(probes):,}\n")
    f.write(f"Unique device MACs probing:             {len(unique_probe_macs):,}\n")
    f.write(f"  Randomized:                           {randomized_count:,} "
            f"({randomized_count/max(1,len(unique_probe_macs))*100:.1f}%)\n")
    f.write(f"  Real (likely older devices):          {real_count:,} "
            f"({real_count/max(1,len(unique_probe_macs))*100:.1f}%)\n")
    f.write(f"Probe requests containing SSID:         {len(leaked):,}\n")
    f.write(f"Unique leaked SSIDs:                    {len(leak_counts):,}\n\n")
    
    f.write("--- RSSI statistics (peak per AP, beacons only) ---\n")
    f.write(f"  Strongest:    {ap_max_rssi.max():>4} dBm\n")
    f.write(f"  Weakest:      {ap_max_rssi.min():>4} dBm\n")
    f.write(f"  Median:       {ap_max_rssi.median():>4.0f} dBm\n")
    f.write(f"  Mean:         {ap_max_rssi.mean():>4.1f} dBm\n\n")
    
    f.write("--- Frame subtype breakdown ---\n")
    for stype, count in subtype_counts.items():
        f.write(f"  {stype:<20s} {count:>8,}\n")
    f.write("\n")
    
    f.write("--- Top 10 most-leaked SSIDs (privacy concern) ---\n")
    f.write(f"  Note: counts are leak EVENTS, not unique devices.\n")
    for ssid, count in top_leaks[:10]:
        f.write(f"  {count:>4}  {ssid}\n")

print(f"  → summary_stats.txt")
print("\nAll analysis complete.")
# just a reminder :)
print("Files written to project folder. Open the PNGs and HTML files to review.")