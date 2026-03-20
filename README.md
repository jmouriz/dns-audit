# DNS Audit

Script de auditoria DNS para revisar si un dominio tiene una configuracion razonable para correo electronico y servicios relacionados.

El objetivo es detectar rapido si existen los registros y endpoints mas comunes para mail, autenticacion y autoconfiguracion: `MX`, `PTR`, `SPF`, `DMARC`, `DKIM`, `SRV`, `TLSA` y certificados TLS en los hosts de correo publicados por el dominio.

## Qué verifica

El script consulta y reporta:

- `SOA`, `NS`, `A` y `AAAA` del dominio principal.
- `A`, `AAAA` y `CNAME` de hosts habituales como `mail`, `autoconfig` y `autodiscover`.
- Registros `MX` del dominio.
- Resolucion `A` y `AAAA` de cada MX.
- `PTR` de las IPs asociadas a los MX.
- Registro `SPF` en el dominio raiz.
- Registro `DMARC` en `_dmarc.<dominio>`.
- Registros `DKIM` usando una lista de selectores conocidos o provista por el usuario.
- Registros `SRV` comunes para correo, autodiscovery, CardDAV y CalDAV.
- Registros `TLSA` para puertos tipicos de correo y HTTPS sobre los hosts publicados en `MX`.
- Certificados TLS de los hosts publicados en `MX` en `25` (STARTTLS), `587` (STARTTLS), `465`, `993` y `443`.

## Limitaciones

- Encontrar registros no implica que la configuracion sea correcta segun RFC ni que pase todas las validaciones de un proveedor de correo.
- La verificacion de DKIM depende de los selectores probados. Si no aparece ninguno, eso no prueba que DKIM no exista.
- Los chequeos TLS y TLSA usan los hosts publicados en `MX`. Si el dominio no tiene `MX`, el script prueba como fallback con `mail.<dominio>`.
- El script inspecciona presencia y resolucion de registros, pero no hace una validacion profunda del contenido de `SPF`, `DMARC` o `TLSA`.

## Requisitos

- `bash`
- `dig`
- `openssl`

En sistemas Debian/Ubuntu:

```bash
sudo apt install dnsutils openssl
```

En Alpine:

```bash
apk add --no-cache bind-tools openssl bash
```

## Uso

```bash
./dns-audit.sh dominio [selectores_csv]
```

Ejemplos:

```bash
./dns-audit.sh ejemplo.com
./dns-audit.sh ejemplo.com default,google,selector1,selector2,mail,dkim
```

## Parametros

- `dominio`: dominio a auditar.
- `selectores_csv`: lista opcional separada por comas de selectores DKIM a probar.

Si no se informa `selectores_csv`, el script usa:

```text
default,selector1,selector2,google,k1,mail,dkim
```

## Salida

La salida esta pensada para lectura humana y usa etiquetas:

- `[OK]` cuando el registro o endpoint existe y responde.
- `[WARN]` cuando falta algo opcional, no responde o no puede confirmarse.
- `[FAIL]` cuando falta un componente importante para un dominio que aparentemente maneja correo.
- `[INFO]` para separar secciones del analisis.

Cuando la salida va a una terminal interactiva, se muestran colores. Si se redirige a archivo o pipeline, la salida se emite sin colores.

## Criterio del script

El script intenta distinguir entre:

- dominios que realmente usan correo, y
- dominios que no publican `MX`.

Por eso:

- si hay `MX`, la ausencia de `SPF` o `DMARC` se reporta como fallo;
- si no hay `MX`, esas ausencias se reportan como advertencia.

Ademas:

- si hay `MX`, los chequeos de `TLSA` y certificados se hacen sobre esos hosts reales;
- si no hay `MX`, el script intenta con `mail.<dominio>` para no perder cobertura basica.

## Configuracion avanzada

### Usar otro binario `dig`

Se puede cambiar el comando de consulta DNS usando la variable de entorno `DIG`:

```bash
DIG=/ruta/a/dig ./dns-audit.sh ejemplo.com
```

### Integracion en pipelines

Como la salida es texto plano, puede redirigirse facilmente:

```bash
./dns-audit.sh ejemplo.com > reporte.txt
```

## Ejemplo de flujo de revision

```bash
./dns-audit.sh ejemplo.com
./dns-audit.sh ejemplo.com default,mail,google,selector2024
```

Una revision tipica consiste en:

1. confirmar que existan `MX`, `SPF` y `DMARC`;
2. revisar que los `MX` resuelvan a IPs con `PTR`;
3. probar selectores DKIM conocidos o propios;
4. validar servicios auxiliares como `SRV`, `TLSA` y certificados.

## Archivo principal

- `dns-audit.sh`: script principal de auditoria.

## Licencia

MIT
