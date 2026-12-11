package securevault.comun;

final class FormatoTramaCliente {

    static final String VERSION_PETICION = "CLI1";
    static final String VERSION_RESPUESTA = "CLI1R";
    static final int CAMPOS_PETICION = 5;
    static final int CAMPOS_RESPUESTA = 3;
    static final int INDICE_MARCA_TIEMPO = 1;
    static final int INDICE_NONCE = 2;
    static final int INDICE_LLAVE_ENVUELTA = 3;
    static final int INDICE_CUERPO_PETICION = 4;
    static final int INDICE_CUERPO_RESPUESTA = 2;

    private FormatoTramaCliente() {
    }

    static String encabezadoRespuesta(String marcaTiempo, String noncePeticion) {
        return FormatoTrama.unir(VERSION_RESPUESTA, marcaTiempo, noncePeticion);
    }
}
