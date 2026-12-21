resource "google_compute_region_ssl_policy" "front" {
  name                      = "front"
  region                    = "europe-west1"
  profile                   = "MODERN"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "DEFERRED"
}

resource "google_compute_region_target_https_proxy" "front" {
  name             = "front"
  region           = "europe-west1"
  url_map          = google_compute_region_url_map.front.id
  ssl_certificates = [google_compute_region_ssl_certificate.front.id]
  ssl_policy       = google_compute_region_ssl_policy.front.id
}
