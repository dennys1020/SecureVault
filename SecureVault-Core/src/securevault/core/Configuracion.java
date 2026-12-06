package securevault.core;

import java.util.Base64;

/**
 * Toda la configuración sensible sale de variables de entorno; nada de secretos en el código ni en archivos del repo.
 *
 *   SV_HOST            IP donde escucha el servidor (por defecto 127.0.0.1)
 *   SV_PUERTO          puerto (por defecto 9443)
 *   SV_IP_PROXY        única IP desde la que se aceptan sockets (por defecto 127.0.0.1)
 *   SV_ACCESS_KEY_ID   identificador de la llave compartida con el proxy
 *   SV_PSK             llave compartida (PSK) en Base64, mínimo 32 bytes; la misma que usa el proxy
 *   SV_LLAVE_TOKEN     llave HMAC de los tokens en Base64, mínimo 32 bytes; solo la conoce el servidor
 *   SV_LLAVE_BD        llave AES-256 del cifrado en reposo en Base64, exactamente 32 bytes
 *   SV_BD_URL          URL JDBC (por defecto jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED)
 *   SV_BD_USUARIO      usuario JDBC de menor privilegio (por defecto sv_core)
 *   SV_BD_CONTRASENA   contraseña de ese usuario
 */
public final class Configuracion {

    private final String host;
    private final int puerto;
    private final String ipProxy;
    private final String accessKeyId;
    private final byte[] psk;
    private final byte[] llaveToken;
    private final byte[] llaveBd;
    private final String urlBd;
    private final String usuarioBd;
    private final String contrasenaBd;

    private Configuracion() {
        host = opcional("SV_HOST", "127.0.0.1");
        puerto = Integer.parseInt(opcional("SV_PUERTO", "9443"));
        ipProxy = opcional("SV_IP_PROXY", "127.0.0.1");
        accessKeyId = requerida("SV_ACCESS_KEY_ID");
        psk = llave("SV_PSK", 32, false);
        llaveToken = llave("SV_LLAVE_TOKEN", 32, false);
        llaveBd = llave("SV_LLAVE_BD", 32, true);
        urlBd = opcional("SV_BD_URL", "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED");
        usuarioBd = opcional("SV_BD_USUARIO", "sv_core");
        contrasenaBd = requerida("SV_BD_CONTRASENA");
    }

    public static Configuracion desdeEntorno() {
        return new Configuracion();
    }

    private static String requerida(String nombre) {
        String valor = System.getenv(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException("Falta la variable de entorno " + nombre);
        }
        return valor.trim();
    }

    private static String opcional(String nombre, String porDefecto) {
        String valor = System.getenv(nombre);
        return valor == null || valor.trim().isEmpty() ? porDefecto : valor.trim();
    }

    private static byte[] llave(String nombre, int bytes, boolean exacta) {
        byte[] valor;
        try {
            valor = Base64.getDecoder().decode(requerida(nombre));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("La variable " + nombre + " no es Base64 válido");
        }
        if (exacta ? valor.length != bytes : valor.length < bytes) {
            throw new IllegalStateException("La variable " + nombre + " debe tener " + (exacta ? "" : "al menos ")
                    + bytes + " bytes");
        }
        return valor;
    }

    public String host() { return host; }
    public int puerto() { return puerto; }
    public String ipProxy() { return ipProxy; }
    public String accessKeyId() { return accessKeyId; }
    public byte[] psk() { return psk.clone(); }
    public byte[] llaveToken() { return llaveToken.clone(); }
    public byte[] llaveBd() { return llaveBd.clone(); }
    public String urlBd() { return urlBd; }
    public String usuarioBd() { return usuarioBd; }
    public String contrasenaBd() { return contrasenaBd; }
}
