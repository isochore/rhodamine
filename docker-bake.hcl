variable "REGISTRY" {
  default = "ghcr.io/isochore/rhodamine"
}

variable "VERSION" {
  default = "devel"
}

# The image e2e has the programs of the end-to-end tests, and a release does not need it.
group "default" {
  targets = ["controller", "agent", "wire", "enforcer"]
}

target "image" {
  name   = component
  matrix = { component = ["controller", "agent", "wire", "enforcer", "e2e"] }
  target = component
  tags   = ["${REGISTRY}/${component}:${VERSION}"]
  args   = { VERSION = VERSION }
  labels = {
    "org.opencontainers.image.licenses" = "Apache-2.0 AND (GPL-2.0-only OR BSD-2-Clause)"
    "org.opencontainers.image.source"   = "https://github.com/isochore/rhodamine"
    "org.opencontainers.image.version"  = VERSION
  }
}
