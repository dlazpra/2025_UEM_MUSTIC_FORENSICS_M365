3.	MANUAL DE USUARIO

1. Introducción

El presente manual de usuario describe el funcionamiento y uso de la herramienta desarrollada en el marco del Trabajo Fin de Máster “Adquisición forense de recursos en la nube para Office 365”. Está dirigido a analistas forenses, peritos judiciales y equipos de respuesta a incidentes que necesiten realizar adquisiciones digitales en entornos Microsoft 365 y locales, preservando la integridad de la evidencia y garantizando la cadena de custodia.

La herramienta implementada en Python con interfaz gráfica (Streamlit) permite:

-	Configurar y gestionar casos forenses.

-	Autenticarse en un Tenant de Microsoft 365 mediante MSAL y Graph API.

-	Descargar artefactos clave de Entra ID, Exchange Online y OneDrive/SharePoint.

-	Realizar ingestas de ficheros y carpetas locales.

-	Calcular hashes criptográficos (SHA-256), mantener un manifest.json y generar un hash maestro.

-	Firmar y verificar manifiestos mediante Ed25519.

-	Generar informes en CSV/HTML y empaquetados en ZIP (“bolsa de evidencias”).

-	Verificar la integridad de las adquisiciones, detectando alteraciones posteriores.

2. Requisitos previos

Antes de iniciar la herramienta, el usuario debe asegurarse de disponer de:

Cuenta Microsoft 365 con permisos delegados y, opcionalmente, licencias P1/P2 para acceso a auditorías avanzadas.

Aplicación registrada en Entra ID con los permisos requeridos:

-	AuditLog.Read.All

-	Mail.Read

-	Files.Read.All

-	Sites.Read.All

-	User.Read.All

Entorno local con Python 3.13 y las librerías principales:
streamlit, msal, requests, jsonschema, cryptography, rich, qrcode.

3. Inicio de la aplicación

Abrir una terminal en el directorio raíz de la herramienta.

Ejecutar: run_panel.py


El navegador abrirá la interfaz gráfica principal (Streamlit).

En la pantalla inicial se muestran las opciones:

-	Crear nuevo caso

-	Abrir caso existente

-	Configuración de permisos y autenticación

 
Figura 36. Inicio de la aplicación

4. Gestión de casos

Un caso representa una investigación forense. Cada caso incluye:

Carpeta de trabajo estructurada (audit/, mail/, files/, reports/, logs/).

 
Figura 37. Estructura del caso.

manifest.json con metadatos de todas las evidencias.

Logs de auditoría y bitácora de acciones.

Informes en CSV y HTML con códigos QR para verificación.

4.1 Crear nuevo caso (Figura 36)

Seleccionar “Nuevo caso”.

Introducir nombre y descripción.

Se generará automáticamente la estructura de carpetas y un manifest.json vacío.

4.2 Abrir caso existente (Figura 36)

Seleccionar la opción “Abrir caso”.

Escoger la carpeta del caso.

Se cargará el manifest.json y se mostrará en la interfaz.

5. Autenticación en Microsoft 365 (Figura 36)

-	Seleccionar “Configurar acceso a Microsoft 365”.

-	Iniciar sesión con el flujo de código de dispositivo proporcionado por MSAL.

-	Una vez autenticado, la herramienta guardará un token en caché.

-	Al completarse, se mostrarán los permisos disponibles y la confirmación de conexión.

6. Adquisición de evidencias
6.1 Ingesta local

Archivo único: seleccionar un fichero y la herramienta calculará el hash, lo añadirá al manifest y actualizará los logs.

 
Figura 38. Ingesta de archivo

Carpeta con filtros: permite elegir directorio y definir filtros por extensión, tamaño o fecha. Existe modo “dry-run” para previsualizar qué archivos serán añadidos.

 
Figura 39. Ingesta de carpeta

6.2 Adquisición remota (Graph API)

-	Sign-ins (Entra ID) → genera signins.jsonl.

-	Directory Audits → genera directory_audits.jsonl.

-	Metadatos de correo (Exchange Online) → genera messages_meta.jsonl.

-	Listado de OneDrive raíz → genera drive_root_list.jsonl.

Cada adquisición se incorpora al manifest.json y queda registrada con metadatos (hash, usuario, timestamp, tamaño, etc.).

 
Figura 40. Adquisición remota de M365

7. Preservación e integridad

-	Todos los ficheros adquiridos se copian en streaming con escritura atómica para evitar truncamientos.

-	Se genera un doble hash SHA-256 (origen/destino) para comprobar exactitud.

-	El hash maestro resume todo el conjunto del manifiesto.

8. Firma y verificación

-	La opción “Firmar manifiesto” permite aplicar una firma Ed25519 al manifest.json.

-	La opción “Verificar firma” comprueba la validez de la firma frente a la clave pública configurada.

-	En caso de alteraciones o datos añadidos fuera del flujo, la verificación devuelve “inválido”.

9. Informes y exportación

-	Informe HTML: contiene resumen de evidencias, hash maestro y código QR.
 
Figura 41. Informe HTML

-	Informe CSV: listado tabular de artefactos.
 
Figura 42. Informe CSV.

-	Bolsa de evidencias (ZIP): incluye evidencias, manifiesto, logs y reportes listos para custodia.

10. Verificación de integridad

Desde la interfaz seleccionar “Verificar ahora”.

El sistema comprueba cada hash y marca:

-	OK → evidencia intacta.

-	MAL → hash modificado.

-	FALTA → evidencia eliminada.


 
Figura 43. Verificación de la integridad
11. Buenas prácticas de uso

-	Crear un caso nuevo por cada investigación.

-	Ejecutar siempre dry-run antes de ingestar grandes directorios.

-	Exportar la bolsa de evidencias al finalizar.

-	Firmar el manifest.json antes de entregar el caso.

-	Mantener los tokens y claves en un entorno seguro, nunca incluirlos en la carpeta de evidencias.

12. Resolución de problemas frecuentes

-	Error de permisos en Graph API → revisar que la aplicación registrada tenga AuditLog.Read.All, Mail.Read, Files.Read.All y consentimiento del administrador.

-	Token caducado → volver a iniciar sesión con código de dispositivo.

-	Verificación fallida → comprobar que el archivo no ha sido modificado o renombrado.

-	Firma inválida → asegurarse de usar la clave pública correcta para verificar. 
