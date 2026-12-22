# MailHook SOC

Herramienta de triaje para analizar correos sospechosos de phishing. Lee un archivo `.eml` o el texto de un correo, busca señales de riesgo y devuelve una puntuación de 0 a 100 con la explicación de cada hallazgo.

El análisis es estático: no abre enlaces ni ejecuta adjuntos, y no se conecta a Internet salvo que actives VirusTotal.

## Qué analiza

- **Cabeceras:** From, Reply-To, Return-Path, Subject, Date, Message-ID y Authentication-Results.
- **Autenticación:** resultado de SPF, DKIM y DMARC.
- **Enlaces:** texto visible que no coincide con el destino, direcciones IP, punycode, acortadores y enlaces ocultos.
- **Adjuntos:** tipo, tamaño, SHA-256, extensiones peligrosas, dobles extensiones y contenido de los ZIP.
- **Lenguaje:** combinaciones de urgencia, amenaza, pago y petición de credenciales.

## Requisitos

- Python 3.9 o superior.
- Ninguna librería externa.
- Edge o Chrome para la ventana de la aplicación. Si no están, se abre en el navegador predeterminado.

## Uso

### Aplicación

Haz doble clic en `Abrir MailHook.pyw`, o ejecuta:

```
python mailhook.py
```

Arrastra el correo a la ventana o pega su texto. Para salir, cierra la ventana.

### Terminal

```
python mailhook.py correo.eml
python mailhook.py correo.eml --html informe.html
```

| Opción | Función |
|---|---|
| `--html RUTA` | Guarda un informe HTML autocontenido |
| `--vt` | Consulta VirusTotal |
| `--vt-max N` | Máximo de consultas a VirusTotal (4 por defecto) |
| `--authserv-id ID` | Servidor de confianza en Authentication-Results |
| `--no-defang` | Muestra las URLs activas, sin `hxxp` ni `[.]` |
| `--no-color` | Desactiva los colores de la terminal |

## Niveles de riesgo

| Puntuación | Nivel | Acción recomendada |
|---|---|---|
| 0-29 | BAJO | Confirmar por otro canal si el correo no se esperaba |
| 30-59 | MEDIO | Revisión manual |
| 60-100 | ALTO | Tratar como phishing, poner en cuarentena y escalar |

Cada categoría tiene un tope de puntos. Algunas señales críticas, como un ejecutable disfrazado, elevan el nivel directamente a ALTO.

## VirusTotal (opcional)

Está desactivado por defecto. Necesita una clave en la variable de entorno `VT_API_KEY`:

```powershell
$env:VT_API_KEY = "tu_clave"
python mailhook.py correo.eml --vt
```

No se suben archivos, pero sí se envían a VirusTotal los hashes de los adjuntos y las URLs completas. No guardes la clave en el código ni en el repositorio.

## Pruebas

```
python -m unittest -v
```

`ejemplo_phishing.eml` debe dar ALTO y `ejemplo_legitimo.eml`, BAJO. Ambos son ficticios e inofensivos.

## Estructura

```
MailHook/
├── Abrir MailHook.pyw
├── mailhook.py
├── test_mailhook.py
├── ejemplo_phishing.eml
├── ejemplo_legitimo.eml
├── requirements.txt
└── README.md
```

## Limitaciones

- Un resultado BAJO no garantiza que el correo sea seguro.
- SPF, DKIM y DMARC se leen de las cabeceras; no se vuelven a verificar.
- Si solo se pega el cuerpo del mensaje, la puntuación es parcial.
- No sigue redirecciones ni analiza la página de destino.
- No lee códigos QR, texto en imágenes, macros ni el interior de los PDF.
- No admite archivos `.msg` de Outlook.
- Los pesos son heurísticos y conviene ajustarlos a cada entorno.
