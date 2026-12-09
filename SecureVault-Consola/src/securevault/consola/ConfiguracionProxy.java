package securevault.consola;

import securevault.comun.CanalSeguroProxy;
import securevault.comun.VariablesEntorno;

import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Configuración del proxy, tomada solo de variables de entorno (docs/protocolo-cliente-proxy.md, sección 9):
 *
 *   SV_PROXY_HOST, SV_PROXY_PUERTO         dónde escucha el proxy (por defecto 0.0.0.0 y 8443)
 *   SV_SERVIDOR_HOST, SV_SERVIDOR_PUERTO   servidor central, único destino del proxy (por defecto 127.0.0.1 y 9443)
 *   SV_ACCESS_KEY_ID, SV_PSK               los mismos valores que usa el servidor
 *   SV_PROXY_KEYSTORE                      ruta de proxy.p12 (la contraseña se lee en AlmacenLlavesProxy)
 *   SV_PROXY_PETICIONES_POR_SEGUNDO        rate limiting por IP (por defecto 5, con ráfaga del doble)
 *   SV_PROXY_CONEXIONES_POR_IP             conexiones simultáneas por IP (por defecto 5)
 */
public final class ConfiguracionProxy {

    public static final String VARIABLE_PUERTO = "SV_PROXY_PUERTO";
    public static final int PUERTO_POR_DEFECTO = 8443;

    private static final String VARIABLE_HOST = "SV_PROXY_HOST";
    private static final String HOST_POR_DEFECTO = "0.0.0.0";
    private static final String VARIABLE_SERVIDOR_HOST = "SV_SERVIDOR_HOST";
    private static final String SERVIDOR_HOST_POR_DEFECTO = "127.0.0.1";
    private static final String VARIABLE_SERVIDOR_PUERTO = "SV_SERVIDOR_PUERTO";
    private static final int SERVIDOR_PUERTO_POR_DEFECTO = 9443;
    private static final String VARIABLE_ACCESS_KEY_ID = "SV_ACCESS_KEY_ID";
    private static final Pattern FORMATO_ACCESS_KEY_ID = Pattern.compile("^[A-Za-z0-9-]{8,64}$");
    private static final String ACCESS_KEY_ID_INVALIDO =
            "SV_ACCESS_KEY_ID debe tener de 8 a 64 caracteres: letras, números o guiones";
    private static final String VARIABLE_PSK = "SV_PSK";
    private static final int BYTES_MINIMOS_PSK = 32;
    private static final String VARIABLE_KEYSTORE = "SV_PROXY_KEYSTORE";
    private static final String VARIABLE_PETICIONES_POR_SEGUNDO = "SV_PROXY_PETICIONES_POR_SEGUNDO";
    private static final int PETICIONES_POR_SEGUNDO_POR_DEFECTO = 5;
    private static final String VARIABLE_CONEXIONES_POR_IP = "SV_PROXY_CONEXIONES_POR_IP";
    private static final int CONEXIONES_POR_IP_POR_DEFECTO = 5;
    private static final int VALOR_MINIMO_DE_LIMITE = 1;
    private static final String LIMITE_INVALIDO = "Los límites de rate limiting y de conexiones deben ser mayores a 0";
    private static final byte CERO = 0;

    private final String host;
    private final int puerto;
    private final String servidorHost;
    private final int servidorPuerto;
    private final String accessKeyId;
    private final String rutaKeystore;
    private final int peticionesPorSegundo;
    private final int conexionesPorIp;

    private ConfiguracionProxy() {
        host = VariablesEntorno.opcional(VARIABLE_HOST, HOST_POR_DEFECTO);
        puerto = VariablesEntorno.enteroOpcional(VARIABLE_PUERTO, PUERTO_POR_DEFECTO);
        servidorHost = VariablesEntorno.opcional(VARIABLE_SERVIDOR_HOST, SERVIDOR_HOST_POR_DEFECTO);
        servidorPuerto = VariablesEntorno.enteroOpcional(VARIABLE_SERVIDOR_PUERTO, SERVIDOR_PUERTO_POR_DEFECTO);
        accessKeyId = VariablesEntorno.requerida(VARIABLE_ACCESS_KEY_ID);
        rutaKeystore = VariablesEntorno.requerida(VARIABLE_KEYSTORE);
        peticionesPorSegundo = VariablesEntorno.enteroOpcional(VARIABLE_PETICIONES_POR_SEGUNDO,
                PETICIONES_POR_SEGUNDO_POR_DEFECTO);
        conexionesPorIp = VariablesEntorno.enteroOpcional(VARIABLE_CONEXIONES_POR_IP, CONEXIONES_POR_IP_POR_DEFECTO);
        if (!FORMATO_ACCESS_KEY_ID.matcher(accessKeyId).matches()) {
            throw new IllegalStateException(ACCESS_KEY_ID_INVALIDO);
        }
        if (peticionesPorSegundo < VALOR_MINIMO_DE_LIMITE || conexionesPorIp < VALOR_MINIMO_DE_LIMITE) {
            throw new IllegalStateException(LIMITE_INVALIDO);
        }
    }

    public static ConfiguracionProxy desdeEntorno() {
        return new ConfiguracionProxy();
    }

    /**
     * Crea el canal hacia el servidor con la PSK. La PSK solo se usa para derivar las llaves del canal y se borra
     * enseguida; no queda guardada en esta clase.
     */
    public CanalSeguroProxy crearCanalServidor() {
        byte[] psk = VariablesEntorno.llaveConMinimo(VARIABLE_PSK, BYTES_MINIMOS_PSK);
        try {
            return new CanalSeguroProxy(accessKeyId, psk);
        } finally {
            Arrays.fill(psk, CERO);
        }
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
