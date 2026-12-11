package securevault.nucleo.dominio;

import java.math.BigDecimal;

public class OrdenAlmacenada {

    private long id;
    private long idSolicitante;
    private String solicitante;
    private String llavePublicaSolicitante;
    private BigDecimal monto;
    private String beneficiarioCifrado;
    private String descripcionCifrada;
    private String documentoCifrado;
    private String hashDocumento;
    private long marcaTiempo;
    private String firmaSolicitante;
    private String huellaFirma;
    private String estado;
    private String autorizador;
    private String creadaEn;
    private String decididaEn;

    public OrdenAlmacenada() {
    }

    public long getId() {
        return id;
    }

    public void setId(long id) {
        this.id = id;
    }

    public long getIdSolicitante() {
        return idSolicitante;
    }

    public void setIdSolicitante(long idSolicitante) {
        this.idSolicitante = idSolicitante;
    }

    public String getSolicitante() {
        return solicitante;
    }

    public void setSolicitante(String solicitante) {
        this.solicitante = solicitante;
    }

    public String getLlavePublicaSolicitante() {
        return llavePublicaSolicitante;
    }

    public void setLlavePublicaSolicitante(String llavePublicaSolicitante) {
        this.llavePublicaSolicitante = llavePublicaSolicitante;
    }

    public BigDecimal getMonto() {
        return monto;
    }

    public void setMonto(BigDecimal monto) {
        this.monto = monto;
    }

    public String getBeneficiarioCifrado() {
        return beneficiarioCifrado;
    }

    public void setBeneficiarioCifrado(String beneficiarioCifrado) {
        this.beneficiarioCifrado = beneficiarioCifrado;
    }

    public String getDescripcionCifrada() {
        return descripcionCifrada;
    }

    public void setDescripcionCifrada(String descripcionCifrada) {
        this.descripcionCifrada = descripcionCifrada;
    }

    public String getDocumentoCifrado() {
        return documentoCifrado;
    }

    public void setDocumentoCifrado(String documentoCifrado) {
        this.documentoCifrado = documentoCifrado;
    }

    public String getHashDocumento() {
        return hashDocumento;
    }

    public void setHashDocumento(String hashDocumento) {
        this.hashDocumento = hashDocumento;
    }

    public long getMarcaTiempo() {
        return marcaTiempo;
    }

    public void setMarcaTiempo(long marcaTiempo) {
        this.marcaTiempo = marcaTiempo;
    }

    public String getFirmaSolicitante() {
        return firmaSolicitante;
    }

    public void setFirmaSolicitante(String firmaSolicitante) {
        this.firmaSolicitante = firmaSolicitante;
    }

    public String getHuellaFirma() {
        return huellaFirma;
    }

    public void setHuellaFirma(String huellaFirma) {
        this.huellaFirma = huellaFirma;
    }

    public String getEstado() {
        return estado;
    }

    public void setEstado(String estado) {
        this.estado = estado;
    }

    public String getAutorizador() {
        return autorizador;
    }

    public void setAutorizador(String autorizador) {
        this.autorizador = autorizador;
    }

    public String getCreadaEn() {
        return creadaEn;
    }

    public void setCreadaEn(String creadaEn) {
        this.creadaEn = creadaEn;
    }

    public String getDecididaEn() {
        return decididaEn;
    }

    public void setDecididaEn(String decididaEn) {
        this.decididaEn = decididaEn;
    }
}
