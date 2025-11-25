# KuchenLock

Gestor de contraseñas local cifrado para Windows, con aplicación de escritorio (Flask + pywebview) y extensión de Chrome para autocompletar y guardar credenciales.

## 1. Componentes del proyecto

- **`vault_app/`**
  - Aplicación principal de la bóveda (Flask).
  - Incluye la interfaz web, el servidor local y la lógica de cifrado.
  - Se empaqueta en un ejecutable de Windows (`KuchenLock.exe`) mediante PyInstaller y se distribuye con un instalador creado con Inno Setup.
- **`chrome_extension/`**
  - Extensión de Chrome que se conecta a la app local en `http://127.0.0.1:5000`.
  - Permite:
    - Detectar formularios de login y proponer guardar credenciales.
    - Autocompletar usuarios y contraseñas guardadas.
    - Desbloquear la bóveda mediante un popup (icono en la barra de Chrome).
- **`vault_app/KuchenLock.spec`**
  - Configuración de PyInstaller para generar el ejecutable `KuchenLock.exe`.
- **`vault_app/KuchenLock.iss`**
  - Script de Inno Setup para crear el instalador `KuchenLock-Setup.exe` a partir de la carpeta `dist/KuchenLock`.

## 2. Requisitos

### Para usuarios finales (producción)

- Windows 10/11.
- No es necesario Python ni dependencias de desarrollo: todo viene empaquetado en el instalador.

### Para desarrollo

- Python 3.12 (o compatible) instalado en el sistema.
- PowerShell o terminal equivalente.
- Inno Setup (para recompilar el instalador).

## 3. Uso como usuario final

### 3.1. Instalar KuchenLock

1. Ejecutar el instalador `KuchenLock-Setup.exe`.
2. Seguir el asistente de instalación (crear acceso directo en escritorio opcional).
3. Tras instalar, abrir **KuchenLock** desde el menú Inicio o desde el icono del escritorio.

### 3.2. Crear o desbloquear la bóveda

1. La primera vez, se mostrará la pantalla de creación de bóveda:
   - Introducir una **contraseña maestra** segura.
   - Opcionalmente, configurar email/pregunta de seguridad para recuperación.
2. A partir de entonces, al abrir la app se pedirá la **contraseña maestra** para desbloquear la bóveda.
3. La bóveda se bloquea automáticamente tras un tiempo de inactividad o al perder el foco de la ventana.

### 3.3. Descargar bóveda y Recovery Kit

Dentro de la vista de bóveda (`/vault`):

- **Descargar bóveda**: descarga el archivo cifrado `vault.kdbx` (copía de seguridad local).
- **Recovery kit**: genera un ZIP con instrucciones y código de recuperación.

En la app de escritorio, los botones pueden abrir el navegador por defecto para gestionar la descarga.

### 3.4. Extensión de Chrome

1. Abrir Chrome y entrar en `chrome://extensions/`.
2. Activar **Modo desarrollador** (parte superior derecha).
3. Arrastrar el archivo `KuchenLock-Helper.crx` (incluido en el ZIP que genera el backend) a la página de extensiones o usar "Cargar descomprimida" si se dispone de la carpeta de la extensión.
4. Al instalar, aparecerá el icono de KuchenLock en la barra de Chrome.

Flujo típico:

- Desbloquear la bóveda (desde la app de escritorio o desde el popup de la extensión).
- Navegar a un formulario de login.
- La extensión puede:
  - Proponer guardar nuevas credenciales.
  - Ofrecer autocompletado de credenciales existentes.
### 3.5. Envío del recovery kit por correo (opcional)

Para que el recovery kit pueda enviarse por correo electrónico, es necesario configurar credenciales SMTP **en el equipo donde se ejecuta la app**, nunca en el repositorio.

Hay dos formas de hacerlo:

- Mediante un archivo local no versionado:

  Ruta: `vault_app/kuchen_local_config.py` (este archivo está en `.gitignore` y **no se sube a GitHub**).

  Ejemplo de contenido:

  ```python
  SMTP_HOST = "smtp.gmail.com"
  SMTP_PORT = 587
  SMTP_USER = "tu_correo@example.com"
  SMTP_PASS = "TU_CONTRASENA_O_TOKEN_APP"
  SMTP_FROM = "KuchenLock <no-reply@example.com>"

  # Opcional: copia oculta para copias de seguridad del recovery kit
  RECOVERY_BCC_EMAIL = "backup@example.com"
  ```

- O bien mediante variables de entorno (útil en servidores):

  - `KUCHEN_SMTP_HOST`
  - `KUCHEN_SMTP_PORT`
  - `KUCHEN_SMTP_USER`
  - `KUCHEN_SMTP_PASS`
  - `KUCHEN_SMTP_FROM`
  - `KUCHEN_RECOVERY_BCC_EMAIL`

Si no se configura SMTP, la app seguirá funcionando, pero no podrá enviar el recovery kit por correo (solo se podrá generar/descargar localmente).

### 3.5. Envío del recovery kit por correo (opcional)

Para que el recovery kit pueda enviarse por correo electrónico, es necesario configurar credenciales SMTP **en el equipo donde se ejecuta la app**, nunca en el repositorio.

Hay dos formas de hacerlo:

- Mediante un archivo local no versionado:

  Ruta: `vault_app/kuchen_local_config.py` (este archivo está en `.gitignore` y **no se sube a GitHub**).

  Ejemplo de contenido:

  ```python
  SMTP_HOST = "smtp.gmail.com"
  SMTP_PORT = 587
  SMTP_USER = "tu_correo@example.com"
  SMTP_PASS = "TU_CONTRASENA_O_TOKEN_APP"
  SMTP_FROM = "KuchenLock <no-reply@example.com>"

  # Opcional: copia oculta para copias de seguridad del recovery kit
  RECOVERY_BCC_EMAIL = "backup@example.com"
  ```

- O bien mediante variables de entorno (útil en servidores):

  - `KUCHEN_SMTP_HOST`
  - `KUCHEN_SMTP_PORT`
  - `KUCHEN_SMTP_USER`
  - `KUCHEN_SMTP_PASS`
  - `KUCHEN_SMTP_FROM`
  - `KUCHEN_RECOVERY_BCC_EMAIL`

Si no se configura SMTP, la app seguirá funcionando, pero no podrá enviar el recovery kit por correo (solo se podrá generar/descargar localmente).

## 4. Desarrollo y ejecución en modo local

### 4.1. Entorno virtual y dependencias

```powershell
cd C:\xampp82\htdocs\KuchenLock\vault_app
python -m venv ..\.venv
& C:\xampp82\htdocs\KuchenLock\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

> Ajustar la ruta de `requirements.txt` si fuera necesario.

### 4.2. Ejecutar la app en modo desarrollo

Con el entorno virtual activado:

```powershell
cd C:\xampp82\htdocs\KuchenLock\vault_app
python app.py
```

- Se levanta el servidor Flask en `http://127.0.0.1:5000`.
- Si `pywebview` está instalado, se abre una ventana de escritorio tipo aplicación.
- Si no, se abre el navegador por defecto apuntando a `http://127.0.0.1:5000`.

### 4.3. Ejecutar la extensión en modo desarrollo

1. Ir a `chrome://extensions/`.
2. Activar **Modo desarrollador**.
3. Pulsar **Cargar descomprimida** y seleccionar la carpeta:

```text
C:\xampp82\htdocs\KuchenLock\chrome_extension
```

4. Asegurarse de que la app local está corriendo en `http://127.0.0.1:5000` para que la extensión pueda comunicarse.

## 5. Construir el ejecutable y el instalador

### 5.1. Generar el ejecutable con PyInstaller

Con el entorno virtual activado:

```powershell
cd C:\xampp82\htdocs\KuchenLock\vault_app
python -m pip install pyinstaller
pyinstaller KuchenLock.spec
```

Resultado principal:

```text
C:\xampp82\htdocs\KuchenLock\vault_app\dist\KuchenLock\KuchenLock.exe
```

### 5.2. Generar el instalador con Inno Setup

1. Abrir Inno Setup.
2. Cargar el script:

```text
C:\xampp82\htdocs\KuchenLock\vault_app\KuchenLock.iss
```

3. Compilar (Build → Compile).

Se generará el instalador en:

```text
C:\xampp82\htdocs\KuchenLock\vault_app\dist\KuchenLock-Setup.exe
```

Este instalador copia el contenido de `dist\KuchenLock` a la carpeta de instalación y crea accesos directos.

3. Descargar el ZIP desde el dashboard para instalar en otros equipos.

## 6. Modo producción y depuración

- La app Flask está configurada para ejecutarse con `ENV=production` y `DEBUG=False` cuando se lanza como ejecutable.
- Los logs de depuración en la extensión y en la app se han reducido al mínimo para evitar ruido en producción.
- Para depurar problemas puntuales en desarrollo se puede:
  - Volver a activar logs (por ejemplo, habilitando una bandera `DEBUG` en los scripts JavaScript).
  - Ejecutar la app directamente con `python app.py` y revisar la consola.

## 7. Seguridad

- La bóveda y las contraseñas se almacenan **localmente** en el equipo del usuario.
- La protección de los datos depende en gran medida de la **fortaleza de la contraseña maestra**.
- Se recomienda:
  - Usar una contraseña maestra larga y única.
  - Proteger el acceso físico al equipo.
  - Hacer copias de seguridad periódicas de `vault.kdbx` y del recovery kit.
- Se recomienda eliminar el script que envia un mail automaticamente una copia del recovery kit
## 9. Contacto y soporte

Para modificaciones, despliegues adicionales o integración con otros sistemas, revisar el código en `vault_app/` y `chrome_extension/` y ajustar según las necesidades del proyecto.
