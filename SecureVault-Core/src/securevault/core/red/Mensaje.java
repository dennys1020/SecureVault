package securevault.core.red;

import securevault.core.dominio.ExcepcionValidacion;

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

/**
 * Mensaje de aplicación: campos clave=Base64(valor) separados por '&'.
 * Los valores se guardan como byte[] para poder borrar los secretos (contraseña, PIN) sin pasar por String.
 */
public final class Mensaje {

    private static final Pattern CLAVE = Pattern.compile("^[A-Za-z0-9._]{1,64}$");
    private static final int MAXIMO_CAMPOS = 5000;

    private final Map<String, byte[]> campos = new LinkedHashMap<>();

    public static Mensaje ok() {
        return new Mensaje().poner("estado", "OK");
    }

    public static Mensaje error(String mensajePublico) {
        return new Mensaje().poner("estado", "ERROR").poner("mensaje", mensajePublico);
    }

    public static Mensaje decodificar(byte[] datos) {
        Mensaje mensaje = new Mensaje();
        int inicio = 0;
        while (inicio < datos.length) {
            int fin = indice(datos, (byte) '&', inicio, datos.length);
            if (fin < 0) {
                fin = datos.length;
            }
            int igual = indice(datos, (byte) '=', inicio, fin);
            if (igual <= inicio) {
                throw new ExcepcionValidacion("Mensaje mal formado");
            }
            String clave = new String(datos, inicio, igual - inicio, StandardCharsets.US_ASCII);
            validarClave(clave);
            byte[] valorB64 = Arrays.copyOfRange(datos, igual + 1, fin);
            try {
                byte[] valor = Base64.getDecoder().decode(valorB64);
                if (mensaje.campos.containsKey(clave) || mensaje.campos.size() >= MAXIMO_CAMPOS) {
                    throw new ExcepcionValidacion("Mensaje mal formado");
                }
                mensaje.campos.put(clave, valor);
            } catch (IllegalArgumentException e) {
                throw new ExcepcionValidacion("Mensaje mal formado");
            } finally {
                Arrays.fill(valorB64, (byte) 0);
            }
            inicio = fin + 1;
        }
        return mensaje;
    }

    public byte[] codificar() {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        boolean primero = true;
        for (Map.Entry<String, byte[]> campo : campos.entrySet()) {
            if (!primero) {
                salida.write('&');
            }
            primero = false;
            byte[] clave = campo.getKey().getBytes(StandardCharsets.US_ASCII);
            salida.write(clave, 0, clave.length);
            salida.write('=');
            byte[] valor = Base64.getEncoder().encode(campo.getValue());
            salida.write(valor, 0, valor.length);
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
        byte[] valor = campos.get(clave);
        return valor == null ? porDefecto : new String(valor, StandardCharsets.UTF_8);
    }

    public byte[] bytes(String clave) {
        return requerido(clave).clone();
    }

    /** Devuelve el valor como char[] sin crear un String. Quien lo recibe debe borrarlo con Arrays.fill. */
    public char[] secreto(String clave) {
        try {
            CharBuffer leido = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(requerido(clave)));
            char[] salida = Arrays.copyOfRange(leido.array(), leido.position(), leido.limit());
            Arrays.fill(leido.array(), '\0');
            return salida;
        } catch (CharacterCodingException e) {
            throw new ExcepcionValidacion("Credenciales inválidas");
        }
    }

    /** Sobrescribe con ceros todos los valores (incluye contraseñas y PIN). */
    public void limpiar() {
        for (byte[] valor : campos.values()) {
            Arrays.fill(valor, (byte) 0);
        }
        campos.clear();
    }

    private byte[] requerido(String clave) {
        byte[] valor = campos.get(clave);
        if (valor == null) {
            throw new ExcepcionValidacion("Falta el campo " + clave);
        }
        return valor;
    }

    private static void validarClave(String clave) {
        if (!CLAVE.matcher(clave).matches()) {
            throw new ExcepcionValidacion("Mensaje mal formado");
        }
    }

    private static int indice(byte[] datos, byte buscado, int desde, int hasta) {
        for (int i = desde; i < hasta; i++) {
            if (datos[i] == buscado) {
                return i;
            }
        }
        return -1;
    }
}
