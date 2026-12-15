# Informe de seguridad · repo-guardian

- **Repositorio:** `https://github.com/nelsongomezsa/gestionapro`
- **Fecha:** 15/12/2026 04:08 UTC
- **Escáneres:** semgrep, gitleaks
- **Clasificación con IA:** no

## Resumen

| Severidad | Hallazgos |
|---|---|
| Crítica | 0 |
| Alta | 0 |
| Media | 1 |
| Baja | 1 |
| Informativa | 0 |
| **Total** | **2** |

## 1. [Media] MD5 o SHA-1 son débiles

- **Dónde:** `api/src/main/java/com/gestionap/api/security/ContrasenasFiltradas.java:71`
- **Herramienta:** semgrep · regla `java-weak-hash` · CWE-328
```
byte[] h = MessageDigest.getInstance("SHA-1").digest(texto.getBytes(StandardCharsets.UTF_8));
```

## 2. [Baja] CSRF desactivado

- **Dónde:** `api/src/main/java/com/gestionap/api/security/SecurityConfig.java:24`
- **Herramienta:** semgrep · regla `java-spring-csrf-disabled` · CWE-352
```
return http
                // API sin sesión ni cookies: CSRF no aplica con tokens Bearer.
                .csrf(AbstractHttpConfigurer::disable)
```

---
Generado con repo-guardian 0.1.0. Escanea solo repositorios propios o con permiso.