Especificación Criptográfica - vault-rust

1. Resumen Ejecutivo Esta especificación define el protocolo criptográfico
   completo de vault-rust, incluyendo: Transformación de master password a vault
   cifrado Protección de datos en reposo y tránsito Primitivas criptográficas
   con parámetros concretos Preparación para criptografía post-cuántica
   Principios de Diseño Table

# Principio	Implementación

1	Zero-knowledge	Master password nunca abandona el dispositivo
2	Server-blind	Servidor solo recibe datos cifrados o pruebas OPAQUE 3	Domain
separation	Cada operación usa context strings únicos 4	Memory safety	Claves en
RAM son zeroizadas post-uso 5	Brute-force resistance	KDF intencionalmente
costoso 2. Arquitectura Criptográfica 2.1 Flujo de Derivación de Claves plain
Copy Master Password + Salt (16 bytes, aleatorio) ↓ [Argon2id] t=3, m=64MiB, p=4
↓ Master Key (64 bytes) ↓ [HKDF-SHA256] ─┬─→ "vault-rust:vault-encryption:v1" →
AES-256-GCM Key (32B) ├─→ "vault-rust:vault-hmac:v1" → HMAC Key (32B) [opcional]
├─→ "vault-rust:opaque-key:v1" → OPAQUE Key (32B) ├─→
"vault-rust:session-token:v1" → Session Token (32B) └─→
"vault-rust:sync-master:v1" → Sync Key (32B) 3. Especificaciones Técnicas 3.1
Key Derivation Function (KDF) Algoritmo: Argon2id (versión 0x13) - RFC 9106
Table Parámetro	Valor	Justificación Versión	0x13 (v1.3)	Estándar actual
Iteraciones (t)	3	Balance seguridad/rendimiento Memoria (m)	64 MiB (65,536
KiB)	Resistente a GPU/ASIC Paralelismo (p)	4 hilos	Uso multi-core moderno
Longitud salida	64 bytes	Suficiente para múltiples derivaciones Salt	16 bytes
(CSPRNG)	Único por usuario Almacenamiento servidor: (salt, t, m, p) asociados al
usuario Salt se transmite dentro del envelope OPAQUE (registro/login) Modo
Degradado (Dispositivos Limitados) Detección automática: Argon2id tarda > 5
segundos, o Memoria disponible < 128 MiB Degradación permitida (en orden): Table
Paso	Memoria	Iteraciones	Advertencia 1	64 MiB	3	Ninguna (default) 2	32 MiB	2	⚠️
Rendimiento reducido 3	16 MiB	1	⚠️ Seguridad reducida NO negociable: Salt
length, key length, algoritmo. 3.2 Domain Separation (HKDF) Algoritmo:
HKDF-SHA256 (RFC 5869) Parámetros fijos: Input: Master Key (64 bytes de
Argon2id) Hash: SHA-256 Salt HKDF: None (usamos extract-and-expand con master
key como IKM) Context Strings (Domain Separation): Table Propósito	Context
String	Output	Uso Cifrado de vault	vault-rust:vault-encryption:v1	32 bytes	Clave
AES-256-GCM Autenticación HMAC	vault-rust:vault-hmac:v1	32 bytes	Firmas de
integridad OPAQUE	vault-rust:opaque-key:v1	32 bytes	Registro/login OPAQUE Sesión
app-extensión	vault-rust:session-token:v1	32 bytes	Tokens de comunicación
Sincronización	vault-rust:sync-master:v1	32 bytes	Cifrado de datos sync Nota: El
sufijo :v1 permite versionado futuro sin breaking changes. Implementación de
Referencia (Rust) rust Copy use hkdf::Hkdf; use sha2::Sha256; use
zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)] struct DerivedKey(Box<[u8]>);

fn derive_key(master: &[u8; 64], context: &[u8], length: usize) -> DerivedKey {
let hkdf = Hkdf::<Sha256>::new(None, master); let mut okm = vec![0u8; length];
hkdf.expand(context, &mut okm).expect("length <= 255*HashLen");
DerivedKey(okm.into_boxed_slice()) } 3.3 Cifrado de Datos (AEAD) Algoritmo
Principal: AES-256-GCM Especificación: NIST SP 800-38D Clave: 32 bytes (de HKDF
context vault-encryption) Nonce: 12 bytes (96 bits) Tag de autenticación: 16
bytes (128 bits) Algoritmo Alternativo: ChaCha20-Poly1305 Uso: Dispositivos sin
aceleración AES-NI Selección: Automática por detección de hardware en runtime
Gestión de Nonces (Crítico) Prohibido: Nonces aleatorios (riesgo de colisión con
96 bits) Esquema Determinístico: plain Copy Nonce (12 bytes) = [Timestamp (8
bytes) || Counter (4 bytes)]

Timestamp: microsegundos desde Unix epoch (u64) Counter: u32 incremental por
operación de cifrado Manejo de Estado: Estado (timestamp, counter) almacenado
localmente cifrado Fallback: si se pierde el contador, usar timestamp + random(4
bytes) Rotación: si timestamp cambia, resetear counter a 0 Formato de Ciphertext
Table Campo	Tamaño	Descripción version	1 byte	0x01=AES-256-GCM,
0x02=ChaCha20-Poly1305 nonce	12 bytes	Timestamp + Counter
ciphertext	variable	Datos cifrados tag	16 bytes	Tag de autenticación AEAD
Additional Authenticated Data (AAD): Metadatos del ítem (URL, nombre, tipo) se
incluyen en AAD AAD no cifrado pero autenticado (integridad verificable) Ejemplo
de Generación de Nonce (Rust) rust Copy use std::time::{SystemTime, UNIX_EPOCH};

struct NonceState { last_timestamp: u64, counter: u32, }

fn generate_nonce(state: &mut NonceState) -> [u8; 12] { let now =
SystemTime::now() .duration_since(UNIX_EPOCH) .unwrap() .as_micros() as u64;

    // Resetear contador si el timestamp avanzó
    if now != state.last_timestamp {
        state.last_timestamp = now;
        state.counter = 0;
    }

    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&now.to_be_bytes());
    nonce[8..12].copy_from_slice(&state.counter.to_be_bytes());

    state.counter = state.counter.wrapping_add(1);
    nonce

} 3.4 Memory Safety (Zeroize) Crates Requeridos Table Crate	Versión	Propósito
zeroize	^1.7	Zeroización de memoria zeroize_derive	^1.7	Macros ZeroizeOnDrop
secmem	^0.3	mlock/VirtualLock (evita swap) Clasificación de Datos REQUIERE
zeroización: Master password (transitorio en RAM) Master key (64 bytes) Claves
derivadas (AES, HMAC, sesión) Tokens de sesión Estado de nonces descifrado NO
requiere zeroización: Salt (público por diseño) Nonces (transmitidos en claro)
Ciphertext (ya protegido) Parámetros Argon2 (públicos) Patrones de
Implementación rust Copy use zeroize::{Zeroize, ZeroizeOnDrop}; use
secmem::SecBox;

// 1. Estructuras con zeroización automática #[derive(Zeroize, ZeroizeOnDrop)]
struct MasterKey([u8; 64]);

#[derive(Zeroize, ZeroizeOnDrop)] struct AesKey([u8; 32]);

// 2. Allocación en memoria bloqueada (anti-swap) fn secure_derive_key(master:
&MasterKey) -> SecBox<AesKey> { let mut secure_key = SecBox::new(AesKey([0u8;
32])); // ... derivación ... secure_key }

// 3. Zeroización explícita en errores fn decrypt_with_key(key: &mut AesKey,
ciphertext: &[u8]) -> Result<Vec<u8>, Error> { let result = aead_decrypt(key,
ciphertext); if result.is_err() { key.zeroize(); // Limpieza temprana en error }
result } 4. Constantes Criptográficas Table Constante	Valor	Descripción
MASTER_KEY_LEN	64 bytes	Salida de Argon2id SALT_LEN	16 bytes	Entropía inicial
del KDF NONCE_LEN	12 bytes	Nonce AEAD (96 bits) AES_KEY_LEN	32 bytes	Clave de
cifrado TAG_LEN	16 bytes	Tag de autenticación SESSION_TOKEN_LEN	32 bytes	Tokens
de sesión ARGON2_TIME	3	Iteraciones por defecto ARGON2_MEM_KB	65,536	Memoria en
KiB (64 MiB) ARGON2_PARALLEL	4	Hilos paralelos ARGON2_VERSION	0x13	Argon2 v1.3
5. Test Vectors (Interoperabilidad) Estado: Pendiente de generación tras
implementación final. 5.1 Vector: Argon2id plain Copy Parámetros: Password:
"test123" Salt: 00000000000000000000000000000000 (16 bytes hex) Time: 3 Memory:
65536 KiB Parallelism: 4 Output length: 64

Salida esperada (hex): [GENERAR TRAS IMPLEMENTAR - placeholder] 5.2 Vector:
HKDF-SHA256 plain Copy Input: Master key: 010101...01 (64 bytes) Context:
"vault-rust:vault-encryption:v1" Output length: 32

Salida esperada (hex): [GENERAR TRAS IMPLEMENTAR - placeholder] 5.3 Vector:
AES-256-GCM plain Copy Input: Key:
0000000000000000000000000000000000000000000000000000000000000000 (32 bytes)
Nonce: 000000000000000000000000 (12 bytes) Plaintext: "Hello Vault" (11 bytes)
AAD: "metadata" (8 bytes)

Ciphertext + Tag esperado (hex): [GENERAR TRAS IMPLEMENTAR - placeholder] 6.
Roadmap Post-Cuántico 6.1 Estrategia de Transición Table
Versión	Estrategia	Estado v1	Clásico únicamente (Curve25519 + AES)	Actual
v1.5	Híbrido opcional (clásico + ML-KEM-768)	Planificado v2	Híbrido obligatorio
con fallback clásico	Futuro 6.2 Diseño Híbrido (v1.5+) plain Copy Shared Secret
Híbrido = ECDH(Curve25519) + ML-KEM-768 Master Key = HKDF( input:
concat(ecdh_secret, mlkem_secret), context: "vault-rust:post-quantum:v1",
length: 64 ) 6.3 Formato Extendido de Ciphertext (v1.5+) Table
Campo	Tamaño	Descripción version	1 byte	0x03=Híbrido pq_flag	1 byte	Algoritmos
PQ usados ecdh_pubkey	32 bytes	Clave pública X25519 mlkem_ct	~1,184
bytes	Ciphertext ML-KEM-768 aead_ciphertext	variable	Datos cifrados clásicos
Consideraciones: Claves públicas PQ son grandes (~1-2 KB) → impacto en sync
Mitigación: compresión + cache local agresiva 7. Checklist de Implementación [ ]
Benchmarks Argon2id en hardware objetivo (validar t=3, m=64MiB) [ ]
Implementación HKDF con domain separation verificada [ ] AES-256-GCM con nonce
determinístico (esquema timestamp+counter) [ ] Integración zeroize en todas las
estructuras de claves [ ] Test vectors generados y validados contra
implementación de referencia [ ] Código de ejemplo para cada primitiva
criptográfica [ ] Documentación de estrategia post-cuántica [ ] Pendiente:
Revisión por pares de esta especificación 8. Referencias RFC 5869 - HKDF RFC
9106 - Argon2 NIST SP 800-38D - GCM OPAQUE Protocol FIPS 203 (ML-KEM) -
Post-cuántico

