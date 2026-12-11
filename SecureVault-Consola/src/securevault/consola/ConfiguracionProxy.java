package securevault.consola;

import securevault.comun.VariablesEntornoComun;

public final class ConfiguracionProxy {

    public static final String VARIABLE_PUERTO = "SV_PROXY_PUERTO";
    public static final int PUERTO_PREDETERMINADO = 8443;

    private static final String VARIABLE_HOST = "SV_PROXY_HOST";
    private static final String HOST_PREDETERMINADO = "0.0.0.0";
    private static final String VARIABLE_HOST_SERVIDOR = "SV_SERVIDOR_HOST";
    private static final String HOST_SERVIDOR_PREDETERMINADO = "127.0.0.1";
    private static final String VARIABLE_PUERTO_SERVIDOR = "SV_SERVIDOR_PUERTO";
    private static final int PUERTO_SERVIDOR_PREDETERMINADO = 9443;
    private static final String VARIABLE_ALMACEN = "SV_PROXY_KEYSTORE";
    private static final String VARIABLE_PETICIONES_POR_SEGUNDO = "SV_PROXY_PETICIONES_POR_SEGUNDO";
    private static final int PETICIONES_POR_SEGUNDO_PREDETERMINADAS = 5;
    private static final String VARIABLE_CONEXIONES_POR_IP = "SV_PROXY_CONEXIONES_POR_IP";
    private static final int CONEXIONES_POR_IP_PREDETERMINADAS = 5;
    private static final int VALOR_LIMITE_MINIMO = 1;
    private static final String LIMITE_INVALIDO = "Los límites de rate limiting y de conexiones deben ser mayores a 0";

    private final String host;
    private final int puerto;
    private final String hostServidor;
    private final int puertoServidor;
    private final String rutaAlmacen;
    private final int peticionesPorSegundo;
    private final int conexionesPorIp;

    private ConfiguracionProxy() {
        host = VariablesEntornoComun.getOpcional(VARIABLE_HOST, HOST_PREDETERMINADO);
        puerto = VariablesEntornoComun.getEnteroOpcional(VARIABLE_PUERTO, PUERTO_PREDETERMINADO);
        hostServidor = VariablesEntornoComun.getOpcional(VARIABLE_HOST_SERVIDOR, HOST_SERVIDOR_PREDETERMINADO);
        puertoServidor =
                VariablesEntornoComun.getEnteroOpcional(VARIABLE_PUERTO_SERVIDOR, PUERTO_SERVIDOR_PREDETERMINADO);
        rutaAlmacen = VariablesEntornoComun.getRequerida(VARIABLE_ALMACEN);
        peticionesPorSegundo = VariablesEntornoComun.getEnteroOpcional(VARIABLE_PETICIONES_POR_SEGUNDO,
                PETICIONES_POR_SEGUNDO_PREDETERMINADAS);
        conexionesPorIp =
                VariablesEntornoComun.getEnteroOpcional(VARIABLE_CONEXIONES_POR_IP, CONEXIONES_POR_IP_PREDETERMINADAS);
        if (peticionesPorSegundo < VALOR_LIMITE_MINIMO || conexionesPorIp < VALOR_LIMITE_MINIMO) {
            throw new IllegalStateException(LIMITE_INVALIDO);
        }
    }

    public static ConfiguracionProxy desdeEntorno() {
        return new ConfiguracionProxy();
    }

    public String getHost() {
        return host;
    }

    public int getPuerto() {
        return puerto;
    }

    public String getHostServidor() {
        return hostServidor;
    }

    public int getPuertoServidor() {
        return puertoServidor;
    }

    public String getRutaAlmacen() {
        return rutaAlmacen;
    }

    public int getPeticionesPorSegundo() {
        return peticionesPorSegundo;
    }

    public int getConexionesPorIp() {
        return conexionesPorIp;
    }
}
