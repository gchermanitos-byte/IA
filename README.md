Proyecto Infinix0 — Studio básico

Estructura creada:
- infinix0-backend: backend Express con endpoints para crear proyectos, subir ZIP, listar/leer/guardar archivos y un mini-linter (JS/HTML).
- infinix0-frontend: frontend estático `index.html` con editor, explorador de archivos y botón de comprobación.

Instrucciones rápidas:

1) Backend
```bash
cd infinix0-backend
npm install
npm start
```

El servidor corre por defecto en `http://localhost:3000`.

2) Frontend
Abrir `infinix0-frontend/index.html` en el navegador (o servirlo con un servidor estático).

Notas:
- El lint es un asistente muy simple: JS usa `acorn` para detectar errores de sintaxis; HTML comprueba balance básico de etiquetas.
- Esto es un prototipo; se pueden añadir editor avanzado (Monaco/CodeMirror), upload de carpetas y mejoras de seguridad.
# IA