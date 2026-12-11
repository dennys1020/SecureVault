package securevault.cliente.seguridad;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.TimeUnit;

import securevault.comun.FirmaRsaComun;

/**
 * Construye un certificado X.509 v1 autofirmado con SHA256withRSA usando solo la API pública de Java 8.
 * PKCS12 exige un certificado junto a cada llave privada; aquí solo sirve para transportar la llave pública.
 */
final class CertificadoAutofirmado {

    private static final byte ETIQUETA_ENTERO = 0x02;
    private static final byte ETIQUETA_CADENA_BITS = 0x03;
    private static final byte ETIQUETA_TEXTO_UTF8 = 0x0C;
    private static final byte ETIQUETA_TIEMPO_UTC = 0x17;
    private static final byte ETIQUETA_SECUENCIA = 0x30;
    private static final byte ETIQUETA_CONJUNTO = 0x31;
    private static final byte[] IDENTIFICADOR_SHA256_CON_RSA =
            {0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x0B};
    private static final byte[] PARAMETROS_NULOS = {0x05, 0x00};
    private static final byte[] IDENTIFICADOR_NOMBRE_COMUN = {0x06, 0x03, 0x55, 0x04, 0x03};
    private static final byte[] BITS_SIN_USAR = {0x00};
    private static final int LIMITE_LONGITUD_CORTA = 0x80;
    private static final int BITS_POR_BYTE = 8;
    private static final int MASCARA_BYTE = 0xFF;
    private static final int SIN_BYTES = 0;
    private static final int UN_BYTE = 1;
    private static final int BITS_NUMERO_SERIE = 64;
    private static final long DIAS_VIGENCIA = 3650;
    private static final String FORMATO_TIEMPO_UTC = "yyMMddHHmmss'Z'";
    private static final String ZONA_UTC = "UTC";
    private static final String TIPO_CERTIFICADO = "X.509";

    private CertificadoAutofirmado() {
    }

    static X509Certificate crear(KeyPair parLlaves, String nombreComun) throws GeneralSecurityException {
        byte[] algoritmoFirma = codificar(ETIQUETA_SECUENCIA, unir(IDENTIFICADOR_SHA256_CON_RSA, PARAMETROS_NULOS));
        byte[] nombre = crearNombre(nombreComun);
        BigInteger numeroSerie = new BigInteger(BITS_NUMERO_SERIE, new SecureRandom()).add(BigInteger.ONE);
        byte[] datosCertificado = codificar(ETIQUETA_SECUENCIA, unir(
                codificar(ETIQUETA_ENTERO, numeroSerie.toByteArray()), algoritmoFirma, nombre,
                crearVigencia(System.currentTimeMillis()), nombre, parLlaves.getPublic().getEncoded()));
        byte[] firma = FirmaRsaComun.firmar(parLlaves.getPrivate(), datosCertificado);
        byte[] certificado = codificar(ETIQUETA_SECUENCIA, unir(datosCertificado, algoritmoFirma,
                codificar(ETIQUETA_CADENA_BITS, unir(BITS_SIN_USAR, firma))));
        CertificateFactory fabrica = CertificateFactory.getInstance(TIPO_CERTIFICADO);
        return (X509Certificate) fabrica.generateCertificate(new ByteArrayInputStream(certificado));
    }

    private static byte[] crearNombre(String nombreComun) {
        byte[] valor = codificar(ETIQUETA_TEXTO_UTF8, nombreComun.getBytes(StandardCharsets.UTF_8));
        byte[] atributo = codificar(ETIQUETA_SECUENCIA, unir(IDENTIFICADOR_NOMBRE_COMUN, valor));
        return codificar(ETIQUETA_SECUENCIA, codificar(ETIQUETA_CONJUNTO, atributo));
    }

    private static byte[] crearVigencia(long inicioMilisegundos) {
        SimpleDateFormat formato = new SimpleDateFormat(FORMATO_TIEMPO_UTC, Locale.ROOT);
        formato.setTimeZone(TimeZone.getTimeZone(ZONA_UTC));
        long finMilisegundos = inicioMilisegundos + TimeUnit.DAYS.toMillis(DIAS_VIGENCIA);
        return codificar(ETIQUETA_SECUENCIA, unir(codificarTiempo(formato, inicioMilisegundos),
                codificarTiempo(formato, finMilisegundos)));
    }

    private static byte[] codificarTiempo(SimpleDateFormat formato, long milisegundos) {
        byte[] texto = formato.format(new Date(milisegundos)).getBytes(StandardCharsets.US_ASCII);
        return codificar(ETIQUETA_TIEMPO_UTC, texto);
    }

    private static byte[] codificar(byte etiqueta, byte[] contenido) {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        salida.write(etiqueta);
        escribirLongitud(salida, contenido.length);
        salida.write(contenido, SIN_BYTES, contenido.length);
        return salida.toByteArray();
    }

    private static void escribirLongitud(ByteArrayOutputStream salida, int longitud) {
        if (longitud < LIMITE_LONGITUD_CORTA) {
            salida.write(longitud);
        } else {
            int cantidadBytes = contarBytes(longitud);
            salida.write(LIMITE_LONGITUD_CORTA | cantidadBytes);
            for (int desplazamiento = (cantidadBytes - UN_BYTE) * BITS_POR_BYTE; desplazamiento >= SIN_BYTES;
                    desplazamiento -= BITS_POR_BYTE) {
                salida.write((longitud >>> desplazamiento) & MASCARA_BYTE);
            }
        }
    }

    private static int contarBytes(int longitud) {
        int cantidadBytes = SIN_BYTES;
        for (int restante = longitud; restante > SIN_BYTES; restante >>>= BITS_POR_BYTE) {
            cantidadBytes += UN_BYTE;
        }
        return cantidadBytes;
    }

    private static byte[] unir(byte[]... partes) {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        for (byte[] parte : partes) {
            salida.write(parte, SIN_BYTES, parte.length);
        }
        return salida.toByteArray();
    }
}
