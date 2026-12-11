package securevault.core;

import securevault.comun.VariablesEntorno;

public final class Configuracion {

    private final String host;
    private final int puerto;
    private final String ipProxy;
    private final byte[] llaveToken;
    private final byte[] llaveBd;
    private final String urlBd;
    private final String usuarioBd;
    private final String contrasenaBd;

    private Configuracion() {
        host = VariablesEntorno.opcional("SV_HOST", "127.0.0.1");
        puerto = VariablesEntorno.enteroOpcional("SV_PUERTO", 9443);
        ipProxy = VariablesEntorno.opcional("SV_IP_PROXY", "127.0.0.1");
        llaveToken = VariablesEntorno.llaveConMinimo("SV_LLAVE_TOKEN", 32);
        llaveBd = VariablesEntorno.llaveExacta("SV_LLAVE_BD", 32);
        urlBd = VariablesEntorno.opcional("SV_BD_URL",
                "jdbc:mysql://127.0.0.1:3306/securevault?sslMode=REQUIRED");
        usuarioBd = VariablesEntorno.opcional("SV_BD_USUARIO", "sv_core");
        contrasenaBd = VariablesEntorno.requerida("SV_BD_CONTRASENA");
    }

    public static Configuracion desdeEntorno() {
        return new Configuracion();
    }

    public String host() {
        return host;
    }

    public int puerto() {
        return puerto;
    }

    public String ipProxy() {
        return ipProxy;
    }

    public byte[] llaveToken() {
        return llaveToken.clone();
    }

    public byte[] llaveBd() {
        return llaveBd.clone();
    }

    public String urlBd() {
        return urlBd;
    }

    public String usuarioBd() {
        return usuarioBd;
    }

    public String contrasenaBd() {
        return contrasenaBd;
    }

}
