# TODO - vault-rust

## Fase 1: MVP (Mínimo Producto Viable)

- [ ] Threat Model documentado (especificación de seguridad)
- [ ] Cryptography protocol implementado (Argon2id + AES-256-GCM + HKDF)
- [ ] GhostSync protocol implementado (OPAQUE + Merkle Tree)
- [ ] CLI básico (vault add, vault get, vault list, vault sync)
- [ ] Almacenamiento local de contraseñas cifradas
- [ ] Zeroize en RAM para todas las claves

## Fase 2: Extensión de navegador

- [ ] Extensión para Chrome/Chromium
- [ ] Autocompletado de formularios
- [ ] Detección automática de login/password
- [ ] Comunicación segura con app nativa (IPC/socket local)
- [ ] Sesiones cortas (1 hora por defecto)
- [ ] Limpieza automática al cerrar navegador

## Fase 3: Sincronización multi-dispositivo

- [ ] Servidor backend (Axum) para coordinación
- [ ] Registro y login con OPAQUE
- [ ] Sincronización push/pull con Merkle Tree
- [ ] Resolución de conflictos (Last Write Wins + historial)
- [ ] Revocación remota de sesiones

## Fase 4: Features avanzados

- [ ] TOTP integrado (generador de códigos 2FA)
- [ ] Health dashboard (contraseñas débiles, reutilizadas)
- [ ] Historial de versiones (últimas 10 por ítem)
- [ ] Exportador a formato estándar (para migrar a otros gestores)
- [ ] CLI avanzado (vault health, vault history, vault export)

## Fase 5: Multi-plataforma

- [ ] Extensión para Firefox
- [ ] Extensión para Safari
- [ ] PWA mobile (iOS/Android)
- [ ] QR transfer entre dispositivos del mismo usuario

## Fase 6: Post-Quantum (v2)

- [ ] Investigar ML-KEM-768
- [ ] Implementar modo híbrido (clásico + PQ)
- [ ] Migración transparente para usuarios existentes

## Infraestructura y documentación

- [ ] CI/CD con tests criptográficos
- [ ] Test vectors para validar implementación
- [ ] Documentación de usuario (cómo usarlo)
- [ ] Documentación de desarrollo (cómo contribuir)
- [ ] Guía de seguridad para usuarios sin cifrado de disco

## Features descartadas (por anonimato)

- ❌ Importadores de otros gestores (Bitwarden, 1Password, LastPass)
- ❌ Telemetría o analytics
- ❌ Sincronización con servicios de terceros

