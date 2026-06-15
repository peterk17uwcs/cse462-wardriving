#include <WiFi.h>
#include "esp_wifi.h"
// Counter so we can see frames arriving
unsigned long frame_count = 0;

// This function gets called every time the ESP32 hears a WiFi frame
// Rate-limit: skip if we've seen this exact (mac, channel) very recently
#include <map>
struct LastSeen {
  unsigned long ms;
};
std::map<uint64_t, LastSeen> seen_recently;

void IRAM_ATTR sniffer_callback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  wifi_pkt_rx_ctrl_t ctrl = pkt->rx_ctrl;
  uint8_t* payload = pkt->payload;
  int payload_len = ctrl.sig_len;
  
  uint8_t frame_subtype = (payload[0] & 0xF0) >> 4;
  uint8_t* mac = &payload[10];
  
  // Pack MAC + channel into a 64-bit key for deduping
  uint64_t key = ((uint64_t)mac[0] << 40) | ((uint64_t)mac[1] << 32) |
                 ((uint64_t)mac[2] << 24) | ((uint64_t)mac[3] << 16) |
                 ((uint64_t)mac[4] << 8)  | ((uint64_t)mac[5]);
  key = (key << 8) | ctrl.channel;
  
  unsigned long now = millis();
  auto it = seen_recently.find(key);
  if (it != seen_recently.end() && (now - it->second.ms) < 2000) {
    return;  // We saw this exact AP on this channel in the last 2 seconds — skip
  }
  seen_recently[key] = {now};
  
  // Cap the map size so it doesn't grow forever
  if (seen_recently.size() > 500) seen_recently.clear();
  
  // Extract SSID (same as before)
  char ssid[33] = {0};
  if (frame_subtype == 8 || frame_subtype == 5) {
    if (payload_len > 38 && payload[36] == 0) {
      uint8_t ssid_len = payload[37];
      if (ssid_len > 32) ssid_len = 32;
      memcpy(ssid, &payload[38], ssid_len);
    }
  } else if (frame_subtype == 4) {
    if (payload_len > 26 && payload[24] == 0) {
      uint8_t ssid_len = payload[25];
      if (ssid_len > 32) ssid_len = 32;
      memcpy(ssid, &payload[26], ssid_len);
    }
  }
  
  Serial.printf("%lu,%d,%d,%d,%02x:%02x:%02x:%02x:%02x:%02x,\"%s\"\n",
    millis(), ctrl.rssi, ctrl.channel, frame_subtype,
    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ssid);
  
  frame_count++;
}

void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println("ESP32 WiFi Sniffer starting...");
  Serial.println("ms_timestamp,rssi_dBm,channel,subtype,bssid,ssid");
  
  // Properly initialize the WiFi driver in STA mode first
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  
  // Now enable promiscuous mode
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(sniffer_callback);
  esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);
  
  Serial.println("Sniffer initialized, beginning channel hop");
}
void loop() {
  static int channel = 1;
  esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  delay(250);  // 250ms per channel = ~2.7 seconds for full hop
  channel++;
  if (channel > 11) channel = 1;
}
