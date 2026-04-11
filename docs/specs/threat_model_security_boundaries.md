# Feature: Threat Model - Security Boundaries

## Context & Purpose

Definir el modelo de amenazas para vault-rust, estableciendo qué protegemos,
contra quién, hasta dónde llega nuestra responsabilidad y qué compromisos de
usabilidad asumimos para ser inclusivos con usuarios que no cifran su disco.

## Business Rules

1. El servidor NUNCA debe poder descifrar datos del vault
2. El anonimato del usuario debe mantenerse incluso si el servidor es
   comprometido
3. La extensión del navegador NO debe almacenar claves en disco sin cifrar
4. El usuario debe poder auditar qué dispositivos tienen acceso a su vault
5. Las sesiones deben expirar automáticamente para proteger a usuarios sin
   cifrado de disco
6. La seguridad no debe sacrificar completamente la usabilidad (tradeoffs
   documentados)

## Acceptance Criteria

- [ ] Documentado el Trust Model (qué confiamos y qué no)
- [ ] Identificados los ataques que resistimos (red, físico básico)
- [ ] Especificados los ataques que NO resistimos (robo de dispositivo
      desbloqueado)
- [ ] Definida la estrategia de zero-knowledge sync
- [ ] Establecidos los requisitos de zeroize para RAM
- [ ] Documentada la política de sesiones y expiración
- [ ] Especificado el modelo de comunicación app nativa ↔ extensión

## Technical Constraints

### Trust Assumptions (CONFIAMOS en)

- Kernel del sistema operativo (aislamiento de procesos)
- Hardware CPU (sin side-channels conocidos en implementación)
- El usuario (no va a compartir su master password voluntariamente)
- El navegador (sandbox de extensiones funciona correctamente)
- La comunicación app nativa ↔ extensión (IPC/socket local no interceptable por
  otros procesos no-root)

### NOT Trust Assumptions (NO CONFIAMOS en)

- El servidor de sincronización (puede ser malicioso)
- La red (MITM es posible, por eso todo cifrado)
- Memoria swap/hibernación (por eso zeroize + mlock)
- Otros procesos en la misma máquina (pueden ser malware)
- El filesystem del usuario (la mayoría NO cifra su disco)
- El disco duro (puede ser leído físicamente)

### Adversary Capabilities por escenario

| Escenario                                  | Lee disco      | Escribe disco        | Acceso RAM | Mitigación                           | ¿Resistimos? |
| ------------------------------------------ | -------------- | -------------------- | ---------- | ------------------------------------ | ------------ |
| Red MITM                                   | No             | No                   | No         | TLS + OPAQUE                         | ✅ SÍ        |
| Servidor comprometido                      | Sí (metadatos) | Sí (datos corruptos) | No         | Cifrado E2E + firmas                 | ✅ SÍ        |
| Robo laptop (apagada, disco sin cifrar)    | Sí             | No                   | No         | Argon2id + AES-256-GCM               | ✅ SÍ        |
| Robo laptop (suspendida, disco sin cifrar) | Sí             | Sí                   | Sí (swap)  | mlock + zeroize + deshabilitar swap  | ⚠️ PARCIAL   |
| Robo laptop (desbloqueada, sesión activa)  | Sí             | Sí                   | Sí         | Sesiones cortas + bloqueo automático | ❌ NO        |
| Malware user-space (sesión desbloqueada)   | Sí             | Sí                   | Sí         | [depende del malware]                | ❌ NO        |
| Keylogger hardware                         | Sí             | N/A                  | N/A        | [fuera de alcance]                   | ❌ NO        |

### Extensión del navegador - Requisitos estrictos

La extensión es el punto más vulnerable porque:

- El perfil del navegador suele estar siempre desbloqueado
- Las extensiones tienen menos protección que una app nativa
- El disco puede ser leído por cualquier malware o persona con acceso físico

**Requisitos obligatorios:**

- [ ] NO almacenar ninguna clave en localStorage, IndexedDB, cookies o
      filesystem
- [ ] NO guardar master password ni derivados
- [ ] Mantener claves solo en memoria RAM durante la sesión activa
- [ ] Al cerrar navegador → limpiar toda memoria sensible
- [ ] Al pasar X minutos sin uso (configurable: 15min, 1h, 4h) → limpiar memoria
- [ ] Requerir re-autenticación periódica (ej: cada 8 horas o al reiniciar
      navegador)

**Modelo de comunicación (app nativa ↔ extensión):**

- [ ] Usuario desbloquea vault-rust (app nativa) con master password
- [ ] App nativa genera token de sesión (corto plazo, 1 hora por defecto)
- [ ] Extensión se conecta a app nativa vía:
- [ ] Unix socket (Linux/macOS)
- [ ] Named pipe (Windows)
- [ ] WebSocket en localhost:puerto_aleatorio (fallback)
- [ ] App nativa envía claves a extensión SOLO en RAM, nunca a disco
- [ ] Extensión almacena claves en memoria JS (variables, no storage APIs)
- [ ] Al cerrar navegador o expirar sesión → extensión pierde acceso
- [ ] App nativa puede revocar sesión remotamente (ej: "cerrar todas las
      sesiones")

**Para usuarios sin cifrado de disco (el caso común):**

- El riesgo de robo de laptop con sesión activa es REAL y documentado
- Soluciones implementadas:
  - Sesiones cortas (por defecto 1 hora)
  - Bloqueo automático después de inactividad
  - Opcional: PIN secundario (menos seguro pero más práctico para desbloqueo
    rápido)
  - Opcional: Requerir autenticación biométrica para operaciones sensibles
- Documentación clara: _"Si roban tu laptop MIENTRAS ESTÁ DESBLOQUEADA Y EL
  VAULT ESTÁ ABIERTO, pueden acceder a tus contraseñas. Bloqueá tu sesión
  manualmente (Cmd+Shift+L) o usá sesiones cortas."_

### Cryptographic Boundaries

- Cada clave deriva de master password con Argon2id (salt único por usuario)
- Domain separation con HKDF: diferentes context strings para diferentes
  propósitos
  - `vault-rust:encryption` → AES-256-GCM
  - `vault-rust:hmac` → autenticación
  - `vault-rust:opaque` → OPAQUE registration
  - `vault-rust:session` → tokens de sesión para extensión
- Zeroize obligatorio en RAM para todas las claves después de uso
- Los tokens de sesión deben ser:
  - Cortos (máximo 24 horas, por defecto 1 hora)
  - Rotados automáticamente
  - Revocables remotamente

### Política de Sesiones

| Parámetro                        | Valor por defecto   | Configurable por usuario   |
| -------------------------------- | ------------------- | -------------------------- |
| Duración sesión app nativa       | 8 horas             | ✅ Sí (1h - 24h)           |
| Duración sesión extensión        | 1 hora              | ✅ Sí (15min - 8h)         |
| Inactividad para bloqueo         | 15 minutos          | ✅ Sí (5min - 1h)          |
| Tiempo limpieza RAM en extensión | Inmediato al cerrar | ❌ No                      |
| Re-autenticación obligatoria     | Cada 8 horas        | ❌ No (fijo por seguridad) |

### Non-Goals (explícitamente fuera de alcance - v1)

**No resistimos:**

- Protección contra malware con privilegios de root
- Protección contra keyloggers hardware o software
- Protección contra ataques de canal lateral (Spectre, Meltdown)
- Anonimato contra el proveedor de internet (ISP)
- Resistencia a ataques cuánticos (post-Quantum en roadmap separado)
- Protección contra robo de dispositivo mientras el vault está desbloqueado y
  activo
- Protección contra ataques de timing en la comparación de contraseñas (se
  implementará en v2)

**Compromisos documentados:**

- Seguridad vs Usabilidad: Elegimos sesiones cortas para proteger al 80% de
  usuarios (sin cifrado de disco)
- Los power users con disco cifrado pueden aumentar duración de sesiones (bajo
  su responsabilidad)
- La extensión del navegador es menos segura que la app nativa por diseño
  (tradeoff por conveniencia)

## Riesgos aceptados (y por qué)

| Riesgo                                          | Por qué lo aceptamos                           | Mitigación parcial                                 |
| ----------------------------------------------- | ---------------------------------------------- | -------------------------------------------------- |
| Usuario escribe master password en PC infectada | No podemos proteger contra malware user-space  | Documentar, recomendar 2FA para servicios críticos |
| Robo de laptop desbloqueada                     | Bloquear sesión es responsabilidad del usuario | Sesiones cortas + auto-lock + documentación clara  |
| Extensión maliciosa con acceso a memoria        | Sandbox del navegador debería prevenir         | Comunicación por IPC, nunca almacenar claves       |
| Servidor entrega datos corruptos                | Firmas E2E detectan manipulación               | El cliente rechaza automáticamente                 |

## Definition of Done

- [ ] Threat Model revisado por pares
- [ ] Cada riesgo tiene mitigación documentada o es aceptado explícitamente
- [ ] Los Non-Goals están claramente marcados
- [ ] El equipo acepta que lo que está fuera de alcance NO se implementará en v1
- [ ] La política de sesiones está documentada y justificada
- [ ] El modelo de comunicación app-extensión está especificado
- [ ] Los usuarios sin cifrado de disco tienen guías claras de uso seguro
