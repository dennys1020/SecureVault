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

    public static final String ESTADO_CORRECTO = "OK";
    public static final String ESTADO_ERROR = "ERROR";

    private static final byte SEPARADOR_CAMPOS = '&';
    private static final byte SEPARADOR_CLAVE_VALOR = '=';
    private static final byte BYTE_CERO = 0;
    private static final char CARACTER_NULO = '\0';
    private static final int INICIO = 0;
    private static final int SIGUIENTE_POSICION = 1;
    private static final Pattern FORMATO_LLAVE = Pattern.compile("^[A-Za-z0-9._]{1,64}$");
    private static final int CAMPOS_MAXIMOS = 5000;
    private static final String MENSAJE_MALFORMADO = "Mensaje mal formado";
    private static final String CREDENCIALES_INVALIDAS = "Credenciales inválidas";
    private static final String CAMPO_FALTANTE = "Falta el campo ";

    private final Map<String, byte[]> campos = new LinkedHashMap<>();

    public static Mensaje correcto() {
        return new Mensaje().poner(CampoMensaje.ESTADO, ESTADO_CORRECTO);
    }

    public static Mensaje error(String mensajePublico) {
        return new Mensaje().poner(CampoMensaje.ESTADO, ESTADO_ERROR).poner(CampoMensaje.MENSAJE, mensajePublico);
    }

    public static Mensaje decodificar(byte[] datos) {
        Mensaje mensaje = new Mensaje();
        int inicioCampo = INICIO;
        while (inicioCampo < datos.length) {
            int finCampo = buscarPosicion(datos, inicioCampo, SEPARADOR_CAMPOS);
            mensaje.agregarCampoCodificado(Arrays.copyOfRange(datos, inicioCampo, finCampo));
            inicioCampo = finCampo + SIGUIENTE_POSICION;
        }
        return mensaje;
    }

    public byte[] codificar() {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        boolean esPrimerCampo = true;
        for (Map.Entry<String, byte[]> campo : campos.entrySet()) {
            if (!esPrimerCampo) {
                salida.write(SEPARADOR_CAMPOS);
            }
            esPrimerCampo = false;
            byte[] llave = campo.getKey().getBytes(StandardCharsets.US_ASCII);
            salida.write(llave, INICIO, llave.length);
            salida.write(SEPARADOR_CLAVE_VALOR);
            byte[] valor = Base64.getEncoder().encode(campo.getValue());
            salida.write(valor, INICIO, valor.length);
        }
        return salida.toByteArray();
    }

    public Mensaje poner(String llave, String valor) {
        return ponerBytes(llave, valor.getBytes(StandardCharsets.UTF_8));
    }

    public Mensaje poner(String llave, long valor) {
        return poner(llave, Long.toString(valor));
    }

    public Mensaje ponerBytes(String llave, byte[] valor) {
        validarLlave(llave);
        campos.put(llave, valor.clone());
        return this;
    }

    public boolean contiene(String llave) {
        return campos.containsKey(llave);
    }

    public String getTexto(String llave) {
        return new String(getRequerida(llave), StandardCharsets.UTF_8);
    }

    public String getTextoOPredeterminado(String llave, String valorPredeterminado) {
        String texto = valorPredeterminado;
        if (campos.containsKey(llave)) {
            texto = getTexto(llave);
        }
        return texto;
    }

    public byte[] getBytes(String llave) {
        return getRequerida(llave).clone();
    }

    public char[] getSecreto(String llave) {
        try {
            CharBuffer textoDecodificado = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(getRequerida(llave)));
            char[] secreto = Arrays.copyOfRange(textoDecodificado.array(), textoDecodificado.position(),
                    textoDecodificado.limit());
            Arrays.fill(textoDecodificado.array(), CARACTER_NULO);
            return secreto;
        } catch (CharacterCodingException e) {
            throw new ValidacionExcepcion(CREDENCIALES_INVALIDAS);
        }
    }

    public void limpiar() {
        for (byte[] valor : campos.values()) {
            Arrays.fill(valor, BYTE_CERO);
        }
        campos.clear();
    }

    private void agregarCampoCodificado(byte[] campo) {
        try {
            int posicionSeparador = buscarPosicion(campo, INICIO, SEPARADOR_CLAVE_VALOR);
            if (posicionSeparador == INICIO || posicionSeparador == campo.length) {
                throw new ValidacionExcepcion(MENSAJE_MALFORMADO);
            }
            String llave = new String(campo, INICIO, posicionSeparador, StandardCharsets.US_ASCII);
            validarLlave(llave);
            byte[] valorBase64 = Arrays.copyOfRange(campo, posicionSeparador + SIGUIENTE_POSICION, campo.length);
            try {
                agregarValorNuevo(llave, decodificarBase64(valorBase64));
            } finally {
                Arrays.fill(valorBase64, BYTE_CERO);
            }
        } finally {
            Arrays.fill(campo, BYTE_CERO);
        }
    }

    private void agregarValorNuevo(String llave, byte[] valor) {
        if (campos.containsKey(llave) || campos.size() >= CAMPOS_MAXIMOS) {
            throw new ValidacionExcepcion(MENSAJE_MALFORMADO);
        }
        campos.put(llave, valor);
    }

    private byte[] getRequerida(String llave) {
        byte[] valor = campos.get(llave);
        if (valor == null) {
            throw new ValidacionExcepcion(CAMPO_FALTANTE + llave);
        }
        return valor;
    }

    private static byte[] decodificarBase64(byte[] valorBase64) {
        try {
            return Base64.getDecoder().decode(valorBase64);
        } catch (IllegalArgumentException e) {
            throw new ValidacionExcepcion(MENSAJE_MALFORMADO);
        }
    }

    private static void validarLlave(String llave) {
        if (!FORMATO_LLAVE.matcher(llave).matches()) {
            throw new ValidacionExcepcion(MENSAJE_MALFORMADO);
        }
    }

    private static int buscarPosicion(byte[] datos, int desde, byte destino) {
        int posicion = desde;
        while (posicion < datos.length && datos[posicion] != destino) {
            posicion++;
        }
        return posicion;
    }
}
