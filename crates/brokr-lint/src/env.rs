//! `EMQX_*` environment overrides found in `.env` files, compose files, Kubernetes manifests,
//! Helm templates or the current process environment.
//!
//! EMQX maps `EMQX_A__B__C=value` to the config path `a.b.c`. A variable whose name contains a
