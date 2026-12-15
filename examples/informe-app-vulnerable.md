# Informe de seguridad · repo-guardian

- **Repositorio:** `tests/fixtures/vulnerable-app`
- **Fecha:** 15/12/2026 04:15 UTC
- **Escáneres:** semgrep, gitleaks
- **Clasificación con IA:** no

## Resumen

| Severidad | Hallazgos |
|---|---|
| Crítica | 1 |
| Alta | 4 |
| Media | 4 |
| Baja | 0 |
| Informativa | 0 |
| **Total** | **9** |

## 1. [Crítica] Secreto expuesto (stripe-access-token)

- **Dónde:** `config.env:1`
- **Herramienta:** gitleaks · regla `stripe-access-token` · CWE-798
```
sk_t…[REDACTADO]
```

## 2. [Alta] Consulta SQL construida con formato de texto

- **Dónde:** `api/app.py:14`
- **Herramienta:** semgrep · regla `py-sql-injection-format` · CWE-89
```
cur.execute(f"SELECT * FROM users WHERE name = '{username}'")  # fallo: inyección SQL
```

## 3. [Alta] subprocess con shell=True permite inyección de comandos si entra texto del usuario

- **Dónde:** `api/app.py:19`
- **Herramienta:** semgrep · regla `py-subprocess-shell-true` · CWE-78
```
return subprocess.run(f"ping -c 1 {host}", shell=True)  # fallo: inyección de comandos
```

## 4. [Alta] Desactivar la verificación TLS expone la conexión a ataques man-in-the-middle

- **Dónde:** `api/app.py:27`
- **Herramienta:** semgrep · regla `py-tls-verify-disabled` · CWE-295
```
return requests.get(url, verify=False)  # fallo: TLS desactivado
```

## 5. [Alta] Consulta SQL construida con una plantilla o concatenación de texto

- **Dónde:** `web/app.js:8`
- **Herramienta:** semgrep · regla `js-sql-injection-template` · CWE-89
```
db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
```

## 6. [Media] MD5 o SHA1 no sirven para contraseñas ni firmas

- **Dónde:** `api/app.py:23`
- **Herramienta:** semgrep · regla `py-weak-hash-password` · CWE-328
```
return hashlib.md5(pw.encode()).hexdigest()  # fallo: hash débil
```

## 7. [Media] CORS abierto a cualquier origen

- **Dónde:** `web/app.js:5`
- **Herramienta:** semgrep · regla `js-cors-wildcard` · CWE-942
```
app.use(cors());
```

## 8. [Media] Asignar HTML sin sanear permite XSS

- **Dónde:** `web/app.js:12`
- **Herramienta:** semgrep · regla `js-xss-innerhtml` · CWE-79
```
el.innerHTML = html;
```

## 9. [Media] Guardar tokens de sesión en localStorage los expone a cualquier XSS

- **Dónde:** `web/app.js:16`
- **Herramienta:** semgrep · regla `js-token-in-localstorage` · CWE-922
```
localStorage.setItem("authToken", token);
```

---
Generado con repo-guardian 0.1.0. Escanea solo repositorios propios o con permiso.