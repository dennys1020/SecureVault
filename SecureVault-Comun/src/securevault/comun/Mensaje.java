package securevault.comun;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

public final class Mensaje {

    public static final String CAMPO_ACCION = "accion";
    public static final String CAMPO_IP_CLIENTE = "ipCliente";
    public static final String CAMPO_ESTADO = "estado";
    public static final String CAMPO_MENSAJE = "mensaje";
    public static final String ESTADO_OK = "OK";
    public static final String ESTADO_ERROR = "ERROR";

    private static final byte SEPARADOR_DE_CAMPOS = '&';
    private static final byte SEPARADOR_CLAVE_VALOR = '=';
    private static final byte CERO = 0;
    private static final char CARACTER_NULO = '\0';
    private static final int INICIO = 0;
    private static final int SIGUIENTE_POSICION = 1;
    private static final Pattern FORMATO_CLAVE = Pattern.compile("^[A-Za-z0-9._]{1,64}$");
    private static final int MAXIMO_CAMPOS = 5000;
    private static final String MENSAJE_MAL_FORMADO = "Mensaje mal formado";
    private static final String CREDENCIALES_INVALIDAS = "Credenciales inválidas";
    private static final String FALTA_EL_CAMPO = "Falta el campo ";

    private final Map<String, byte[]> campos = new LinkedHashMap<>();

    public static Mensaje ok() {
        return new Mensaje().poner(CAMPO_ESTADO, ESTADO_OK);
    }

    public static Mensaje error(String mensajePublico) {
        return new Mensaje().poner(CAMPO_ESTADO, ESTADO_ERROR).poner(CAMPO_MENSAJE, mensajePublico);
    }

    public static Mensaje decodificar(byte[] datos) {
        Mensaje mensaje = new Mensaje();
        int inicioDelCampo = INICIO;
        while (inicioDelCampo < datos.length) {
            int finDelCampo = posicionDe(datos, inicioDelCampo, SEPARADOR_DE_CAMPOS);
            mensaje.agregarCampoCodificado(Arrays.copyOfRange(datos, inicioDelCampo, finDelCampo));
            inicioDelCampo = finDelCampo + SIGUIENTE_POSICION;
        }
        return mensaje;
    }

    public byte[] codificar() {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        boolean esPrimerCampo = true;
        for (Map.Entry<String, byte[]> campo : campos.entrySet()) {
            if (!esPrimerCampo) {
                salida.write(SEPARADOR_DE_CAMPOS);
            }
            esPrimerCampo = false;
            byte[] clave = campo.getKey().getBytes(StandardCharsets.US_ASCII);
            salida.write(clave, INICIO, clave.length);
            salida.write(SEPARADOR_CLAVE_VALOR);
            byte[] valor = Base64.getEncoder().encode(campo.getValue());
            salida.write(valor, INICIO, valor.length);
        }
        return salida.toByteArray();
    }

    public Mensaje poner(String clave, String valor) {
        return ponerBytes(clave, valor.getBytes(StandardCharsets.UTF_8));
    }

    public Mensaje poner(String clave, long valor) {
        return poner(clave, Long.toString(valor));
    }

    public Mensaje ponerBytes(String clave, byte[] valor) {
        validarClave(clave);
        campos.put(clave, valor.clone());
        return this;
    }

    public boolean contiene(String clave) {
        return campos.containsKey(clave);
    }

    public String texto(String clave) {
        return new String(requerido(clave), StandardCharsets.UTF_8);
    }

    public String textoOpcional(String clave, String porDefecto) {
        String texto = porDefecto;
        if (campos.containsKey(clave)) {
            texto = texto(clave);
        }
        return texto;
    }

    public byte[] bytes(String clave) {
        return requerido(clave).clone();
    }

    public char[] secreto(String clave) {
        try {
            CharBuffer leido = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(requerido(clave)));
            char[] salida = Arrays.copyOfRange(leido.array(), leido.position(), leido.limit());
            Arrays.fill(leido.array(), CARACTER_NULO);
            return salida;
        } catch (CharacterCodingException e) {
            throw new ExcepcionValidacion(CREDENCIALES_INVALIDAS);
        }
    }

    public void limpiar() {
        for (byte[] valor : campos.values()) {
            Arrays.fill(valor, CERO);
        }
        campos.clear();
    }

    private void agregarCampoCodificado(byte[] campo) {
        try {
            int posicionSeparador = posicionDe(campo, INICIO, SEPARADOR_CLAVE_VALOR);
            if (posicionSeparador == INICIO || posicionSeparador == campo.length) {
                throw new ExcepcionValidacion(MENSAJE_MAL_FORMADO);
            }
            String clave = new String(campo, INICIO, posicionSeparador, StandardCharsets.US_ASCII);
            validarClave(clave);
            byte[] valorBase64 = Arrays.copyOfRange(campo, posicionSeparador + SIGUIENTE_POSICION, campo.length);
            try {
                agregarValorNuevo(clave, decodificarBase64(valorBase64));
            } finally {
                Arrays.fill(valorBase64, CERO);
            }
        } finally {
            Arrays.fill(campo, CERO);
        }
    }

    private void agregarValorNuevo(String clave, byte[] valor) {
        if (campos.containsKey(clave) || campos.size() >= MAXIMO_CAMPOS) {
            throw new ExcepcionValidacion(MENSAJE_MAL_FORMADO);
        }
        campos.put(clave, valor);
    }

    private byte[] requerido(String clave) {
        byte[] valor = campos.get(clave);
        if (valor == null) {
            throw new ExcepcionValidacion(FALTA_EL_CAMPO + clave);
        }
        return valor;
    }

    private static byte[] decodificarBase64(byte[] valorBase64) {
        try {
            return Base64.getDecoder().decode(valorBase64);
        } catch (IllegalArgumentException e) {
            throw new ExcepcionValidacion(MENSAJE_MAL_FORMADO);
        }
    }

    private static void validarClave(String clave) {
        if (!FORMATO_CLAVE.matcher(clave).matches()) {
            throw new ExcepcionValidacion(MENSAJE_MAL_FORMADO);
        }
    }

    private static int posicionDe(byte[] datos, int desde, byte buscado) {
        int posicion = desde;
        while (posicion < datos.length && datos[posicion] != buscado) {
            posicion++;
        }
        return posicion;
    }
}
