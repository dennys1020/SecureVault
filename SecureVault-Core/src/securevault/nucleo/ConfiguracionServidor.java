package securevault.nucleo;

import securevault.comun.VariablesEntornoComun;

public final class ConfiguracionServidor {

    public static final String VARIABLE_HOST = "SV_HOST";
    public static final String HOST_PREDETERMINADO = "127.0.0.1";
    public static final String VARIABLE_PUERTO = "SV_PUERTO";
    public static final int PUERTO_PREDETERMINADO = 9443;

    private static final String VARIABLE_IP_PROXY = "SV_IP_PROXY";
    private static final String IP_PROXY_PREDETERMINADA = "127.0.0.1";
    private static final String VARIABLE_LLAVE_TOKEN = "SV_LLAVE_TOKEN";
    private static final String VARIABLE_LLAVE_BD = "SV_LLAVE_BD";
    private static final int BYTES_LLAVE = 32;
    private static final String VARIABLE_URL_BD = "SV_BD_URL";
    private static final String URL_BD_PREDETERMINADA = "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED";
    private static final String VARIABLE_USUARIO_BD = "SV_BD_USUARIO";
    private static final String USUARIO_BD_PREDETERMINADO = "sv_core";
    private static final String VARIABLE_CONTRASENA_BD = "SV_BD_CONTRASENA";

    private final String host;
    private final int puerto;
    private final String ipProxy;
    private final byte[] llaveToken;
    private final byte[] llaveBaseDatos;
    private final String urlBaseDatos;
    private final String usuarioBaseDatos;
    private final String contrasenaBaseDatos;

    private ConfiguracionServidor() {
        host = VariablesEntornoComun.getOpcional(VARIABLE_HOST, HOST_PREDETERMINADO);
        puerto = VariablesEntornoComun.getEnteroOpcional(VARIABLE_PUERTO, PUERTO_PREDETERMINADO);
        ipProxy = VariablesEntornoComun.getOpcional(VARIABLE_IP_PROXY, IP_PROXY_PREDETERMINADA);
        llaveToken = VariablesEntornoComun.getLlaveConLongitudMinima(VARIABLE_LLAVE_TOKEN, BYTES_LLAVE);
        llaveBaseDatos = VariablesEntornoComun.getLlaveConLongitudExacta(VARIABLE_LLAVE_BD, BYTES_LLAVE);
        urlBaseDatos = VariablesEntornoComun.getOpcional(VARIABLE_URL_BD, URL_BD_PREDETERMINADA);
        usuarioBaseDatos = VariablesEntornoComun.getOpcional(VARIABLE_USUARIO_BD, USUARIO_BD_PREDETERMINADO);
        contrasenaBaseDatos = VariablesEntornoComun.getRequerida(VARIABLE_CONTRASENA_BD);
    }

    public static ConfiguracionServidor desdeEntorno() {
        return new ConfiguracionServidor();
    }

    public String getHost() {
        return host;
    }

    public int getPuerto() {
        return puerto;
    }

    public String getIpProxy() {
        return ipProxy;
    }

    public byte[] getLlaveToken() {
        return llaveToken.clone();
    }

    public byte[] getLlaveBaseDatos() {
        return llaveBaseDatos.clone();
    }

    public String getUrlBaseDatos() {
        return urlBaseDatos;
    }

    public String getUsuarioBaseDatos() {
        return usuarioBaseDatos;
    }

    public String getContrasenaBaseDatos() {
        return contrasenaBaseDatos;
    }
}
