package securevault.core.herramientas;

import securevault.core.datos.BitacoraSeguridad;
import securevault.core.seguridad.HashSecreto;

/**
 * Imprime los INSERT de usuarios (con hash PBKDF2 de contraseña y PIN) y el registro génesis de la bitácora.
 * Uso: java -cp out securevault.core.herramientas.GeneradorSemilla > semilla.sql
 */
public final class GeneradorSemilla {

    private static final String[][] USUARIOS = {
            {"1", "operador1", "Ana Torres (Operadora)", "1"},
            {"2", "operador2", "Luis Méndez (Operador)", "1"},
            {"3", "autorizador1", "Marta Ruiz (Autorizadora)", "2"},
            {"4", "autorizador2", "Jorge Salas (Autorizador)", "2"},
            {"5", "auditor1", "Sofía Herrera (Auditora)", "3"},
    };
    private static final String CONTRASENA_DEMO = "SecureVault#2026";
    private static final String PIN_DEMO = "246810";

    private GeneradorSemilla() {
    }

    public static void main(String[] argumentos) {
        System.out.println("INSERT INTO usuarios (id, nombre_usuario, nombre_completo, id_rol, hash_contrasena, hash_pin) VALUES");
        for (int i = 0; i < USUARIOS.length; i++) {
            String[] u = USUARIOS[i];
            System.out.println("  (" + u[0] + ", '" + u[1] + "', '" + u[2] + "', " + u[3] + ",\n   '"
                    + HashSecreto.generar(CONTRASENA_DEMO.toCharArray()) + "',\n   '"
                    + HashSecreto.generar(PIN_DEMO.toCharArray()) + "')" + (i < USUARIOS.length - 1 ? "," : ";"));
        }
        String fecha = "2026-12-05 00:00:00.000";
        String detalle = "Registro génesis de la cadena SHA-256";
        String hash = BitacoraSeguridad.calcularHash(BitacoraSeguridad.HASH_GENESIS, fecha, null, "SISTEMA",
                "INICIO_BITACORA", "EXITO", detalle, "127.0.0.1");
        System.out.println();
        System.out.println("INSERT INTO bitacora_seguridad (fecha, id_usuario, usuario, accion, resultado, detalle, ip_origen, hash_anterior, hash_actual) VALUES");
        System.out.println("  ('" + fecha + "', NULL, 'SISTEMA', 'INICIO_BITACORA', 'EXITO', '" + detalle + "', '127.0.0.1',\n   '"
                + BitacoraSeguridad.HASH_GENESIS + "',\n   '" + hash + "');");
    }
}
