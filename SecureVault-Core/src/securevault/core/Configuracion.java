package securevault.core;

import securevault.comun.VariablesEntorno;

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
        host = VariablesEntorno.opcional("SV_HOST", "127.0.0.1");
        puerto = VariablesEntorno.enteroOpcional("SV_PUERTO", 9443);
        ipProxy = VariablesEntorno.opcional("SV_IP_PROXY", "127.0.0.1");
        accessKeyId = VariablesEntorno.requerida("SV_ACCESS_KEY_ID");
        psk = VariablesEntorno.llaveConMinimo("SV_PSK", 32);
        llaveToken = VariablesEntorno.llaveConMinimo("SV_LLAVE_TOKEN", 32);
        llaveBd = VariablesEntorno.llaveExacta("SV_LLAVE_BD", 32);
        urlBd = VariablesEntorno.opcional("SV_BD_URL", "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED");
        usuarioBd = VariablesEntorno.opcional("SV_BD_USUARIO", "sv_core");
        contrasenaBd = VariablesEntorno.requerida("SV_BD_CONTRASENA");
    }

    public static Configuracion desdeEntorno() {
        return new Configuracion();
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
