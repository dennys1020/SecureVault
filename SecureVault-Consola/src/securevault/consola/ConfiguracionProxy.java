package securevault.consola;

import securevault.comun.VariablesEntorno;

public final class ConfiguracionProxy {

    public static final String VARIABLE_PUERTO = "SV_PROXY_PUERTO";
    public static final int PUERTO_POR_DEFECTO = 8443;

    private static final String VARIABLE_HOST = "SV_PROXY_HOST";
    private static final String HOST_POR_DEFECTO = "0.0.0.0";
    private static final String VARIABLE_SERVIDOR_HOST = "SV_SERVIDOR_HOST";
    private static final String SERVIDOR_HOST_POR_DEFECTO = "127.0.0.1";
    private static final String VARIABLE_SERVIDOR_PUERTO = "SV_SERVIDOR_PUERTO";
    private static final int SERVIDOR_PUERTO_POR_DEFECTO = 9443;
    private static final String VARIABLE_KEYSTORE = "SV_PROXY_KEYSTORE";
    private static final String VARIABLE_PETICIONES_POR_SEGUNDO = "SV_PROXY_PETICIONES_POR_SEGUNDO";
    private static final int PETICIONES_POR_SEGUNDO_POR_DEFECTO = 5;
    private static final String VARIABLE_CONEXIONES_POR_IP = "SV_PROXY_CONEXIONES_POR_IP";
    private static final int CONEXIONES_POR_IP_POR_DEFECTO = 5;
    private static final int VALOR_MINIMO_DE_LIMITE = 1;
    private static final String LIMITE_INVALIDO = "Los límites de rate limiting y de conexiones deben ser mayores a 0";

    private final String host;
    private final int puerto;
    private final String servidorHost;
    private final int servidorPuerto;
    private final String rutaKeystore;
    private final int peticionesPorSegundo;
    private final int conexionesPorIp;

    private ConfiguracionProxy() {
        host = VariablesEntorno.opcional(VARIABLE_HOST, HOST_POR_DEFECTO);
        puerto = VariablesEntorno.enteroOpcional(VARIABLE_PUERTO, PUERTO_POR_DEFECTO);
        servidorHost = VariablesEntorno.opcional(VARIABLE_SERVIDOR_HOST, SERVIDOR_HOST_POR_DEFECTO);
        servidorPuerto = VariablesEntorno.enteroOpcional(VARIABLE_SERVIDOR_PUERTO, SERVIDOR_PUERTO_POR_DEFECTO);
        rutaKeystore = VariablesEntorno.requerida(VARIABLE_KEYSTORE);
        peticionesPorSegundo = VariablesEntorno.enteroOpcional(VARIABLE_PETICIONES_POR_SEGUNDO,
                PETICIONES_POR_SEGUNDO_POR_DEFECTO);
        conexionesPorIp = VariablesEntorno.enteroOpcional(VARIABLE_CONEXIONES_POR_IP, CONEXIONES_POR_IP_POR_DEFECTO);
        if (peticionesPorSegundo < VALOR_MINIMO_DE_LIMITE || conexionesPorIp < VALOR_MINIMO_DE_LIMITE) {
            throw new IllegalStateException(LIMITE_INVALIDO);
        }
    }

    public static ConfiguracionProxy desdeEntorno() {
        return new ConfiguracionProxy();
    }

    public String host() {
        return host;
    }

    public int puerto() {
        return puerto;
    }

    public String servidorHost() {
        return servidorHost;
    }

    public int servidorPuerto() {
        return servidorPuerto;
    }

    public String rutaKeystore() {
        return rutaKeystore;
    }

    public int peticionesPorSegundo() {
        return peticionesPorSegundo;
    }

    public int conexionesPorIp() {
        return conexionesPorIp;
    }
}
