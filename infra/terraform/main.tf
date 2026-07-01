# Lumina — Hetzner Cloud Infrastructure (Phase 1)
# terraform init && terraform apply

terraform {
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.45"
    }
  }
  required_version = ">= 1.7"

  backend "s3" {
    bucket         = "lumina-terraform-state"
    key            = "lumina/terraform.tfstate"
    region         = "auto"
    endpoint       = "https://fra1.digitaloceanspaces.com"
    skip_credentials_validation = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
  }
}

provider "hcloud" {
  token = var.hcloud_token
}

# ─── Variables ────────────────────────────────────────────

variable "hcloud_token" {
  type        = string
  description = "Hetzner Cloud API token"
  sensitive   = true
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key for server access"
}

variable "domain" {
  type        = string
  default     = "lumina.io"
  description = "Production domain"
}

# ─── SSH Key ──────────────────────────────────────────────

resource "hcloud_ssh_key" "default" {
  name       = "lumina-admin"
  public_key = var.ssh_public_key
}

# ─── Network ──────────────────────────────────────────────

resource "hcloud_network" "lumina" {
  name     = "lumina-net"
  ip_range = "10.0.0.0/16"
}

resource "hcloud_network_subnet" "lumina" {
  network_id   = hcloud_network.lumina.id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = "10.0.1.0/24"
}

# ─── Firewall ─────────────────────────────────────────────

resource "hcloud_firewall" "lumina" {
  name = "lumina-fw"

  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "443"
    description = "HTTPS"
  }
  rule {
    direction  = "in"
    protocol   = "udp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "9443"
    description = "WebTransport (QUIC)"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "9444"
    description = "WebSocket fallback"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "80"
    description = "HTTP (redirect to HTTPS)"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["10.0.0.0/8"]
    port       = "9090"
    description = "Prometheus (internal)"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["10.0.0.0/8"]
    port       = "3000"
    description = "Grafana (internal)"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["10.0.0.0/8"]
    port       = "9100"
    description = "Node Exporter (internal)"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["0.0.0.0/0"]
    port       = "2222"
    description = "SSH (custom port)"
  }
  rule {
    direction  = "in"
    protocol   = "udp"
    source_ips = ["0.0.0.0/0"]
    port       = "2222"
    description = "SSH (custom port, UDP)"
  }
}

# ─── Servers ──────────────────────────────────────────────

resource "hcloud_server" "lumina_api" {
  name        = "lumina-api-1"
  server_type = "cx31"
  image       = "ubuntu-24.04"
  location    = "fsn1"
  ssh_keys    = [hcloud_ssh_key.default.id]
  firewall_ids = [hcloud_firewall.lumina.id]
  network {
    network_id = hcloud_network.lumina.id
    ip         = "10.0.1.10"
  }
  user_data = templatefile("${path.module}/cloud-init.yml", {
    ssh_key     = var.ssh_public_key
    domain      = var.domain
  })
  labels = {
    service = "lumina-server"
    env     = "production"
    tier    = "api"
  }
}

# ─── DNS ──────────────────────────────────────────────────

resource "hcloud_dns_zone" "lumina" {
  name = var.domain
  ttl  = 3600
}

resource "hcloud_dns_record" "api" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "api"
  type    = "A"
  value   = hcloud_server.lumina_api.ipv4_address
  ttl     = 300
}

resource "hcloud_dns_record" "wt" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "wt"
  type    = "A"
  value   = hcloud_server.lumina_api.ipv4_address
  ttl     = 300
}

resource "hcloud_dns_record" "push" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "push"
  type    = "A"
  value   = hcloud_server.lumina_api.ipv4_address
  ttl     = 300
}

resource "hcloud_dns_record" "federation_srv" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "_lumina._tcp.api"
  type    = "SRV"
  value   = "0 0 9443 api.${var.domain}"
  ttl     = 300
}

resource "hcloud_dns_record" "federation_txt" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "_lumina"
  type    = "TXT"
  value   = "v=LU1; key=sha256\$pending"
  ttl     = 300
}

# ─── Outputs ──────────────────────────────────────────────

output "api_ip" {
  value = hcloud_server.lumina_api.ipv4_address
  description = "Production server IP"
}

output "api_domain" {
  value = "api.${var.domain}"
  description = "API endpoint"
}
