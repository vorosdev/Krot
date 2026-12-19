#!/bin/sh
# Script remoto de ejemplo para Krot.
# krot.py lo envia por stdin y lo ejecuta con: sh -s
# Usa sintaxis POSIX sh. Codigo de salida 0 = ok, otro = error.

# Ejemplo 1: datos basicos del sistema
uname -a

# Ejemplo 2: informacion de la distribucion
if [ -r /etc/os-release ]; then
    cat /etc/os-release
fi
