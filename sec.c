#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "consts.h"
#include "io.h"
#include "security.h"

int state_sec = 0;              // Current state for handshake
uint8_t nonce[NONCE_SIZE];      // Store generated nonce to verify signature
uint8_t peer_nonce[NONCE_SIZE]; // Store peer's nonce to sign

//initializes everything
void init_sec(int initial_state) {
    state_sec = initial_state;
    init_io();

    if (state_sec == CLIENT_CLIENT_HELLO_SEND) { 
        //creates clients private and public key
        generate_private_key();     
        derive_public_key();
        derive_self_signed_certificate(); //signed certificate for client
        load_ca_public_key("ca_public_key.bin");  //load CA (use later to verify stuff)
     } else if (state_sec == SERVER_CLIENT_HELLO_AWAIT) {    //server (same thing). gets own private/public key pair
        load_certificate("server_cert.bin");  //loads certificate issued by CA
        load_private_key("server_key.bin"); 
        derive_public_key(); 
     }   
    generate_nonce(nonce, NONCE_SIZE);         //each one of them generate their own nonce   //note: don't need to generate own nonce this does it for you
}

//buf is our payload. in other file input(pkt->payload,length);
ssize_t input_sec(uint8_t* buf, size_t max_length) {
    // // This passes it directly to standard input (working like Project 1)
    // return input_io(buf, max_length);

    switch (state_sec) {
    case CLIENT_CLIENT_HELLO_SEND: {
        print("SEND CLIENT HELLO");
        /* Insert Client Hello sending logic here */
        unsigned int length = 0;   //packet length      

        buf[0] = CLIENT_HELLO;       //1st byte is TYPE

        //- - - - - -2nd and 3rd byte is length of message - - - - - - -
        buf[1] = 0x00;   
        buf[2] = 0x1 + 0x2 + NONCE_SIZE;                    //note: 1 byte for type, 2 bytes for length, 32 bytes for value.
 
//- ----------- - -rest of payload is message (contains nonce)  - - - - - - - - - - -     

        buf[3] = NONCE_CLIENT_HELLO;      //type 

        // - - - - - - - next 2 byteslength of message - - - - - - - - -
        buf[4] = 0x00;     
        buf[5] = NONCE_SIZE;
    
        // - - - - - - - message - - - - - - - - -
        buf += 6;
        memcpy(buf,nonce,NONCE_SIZE); //nonce previously generated     
        buf += NONCE_SIZE; //increment pointer by size of nonce
        length += (6 + NONCE_SIZE); //6 previously added to buf + NONCE_SIZE

        state_sec = CLIENT_SERVER_HELLO_AWAIT;
        return length; 

 
    }
    case SERVER_SERVER_HELLO_SEND: {
        print("SEND SERVER HELLO");

        unsigned int pkt_length = 0;  //get length of pkt
        unsigned int offset = 0;      //buffer offset

        /* Insert Server Hello sending logic here */  
        buf[0] = SERVER_HELLO;    // 1st byte is type

        //LENGTH IS UNKNOWN. GO TO MESSAGE FIRST     msg contains own nonce, certificate, signed client nonce
//- - - - - - - - - - - - message (contains nonce) - - - - - - - - - - - -
 //NONCE - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

        buf[3] = NONCE_SERVER_HELLO;      //type
      
    // - - - - - - - next 2 bytes length of message - - - - - - - - -
        buf[4] = 0x00;     
        buf[5] = NONCE_SIZE;

    // - - - - - - - message - - - - - - - - -
        offset += 6;
        memcpy(buf+offset,nonce,NONCE_SIZE);    //nonce has its own message
        offset += NONCE_SIZE;
        pkt_length += offset; //6 previously added to buf + NONCE_SIZE

//CERTIFICATE  - - - - - - - - - - - - - - - - - - - - (certificate previously loaded. TLV already set)    certsize = pubkey_size + signature_size
        memcpy(buf+offset,certificate,cert_size); //put certificate to buffer   
        offset += cert_size;
        pkt_length += cert_size;
       
//NONCE SIGNATURE - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

        buf[0+offset] = NONCE_SIGNATURE_SERVER_HELLO;  //type

    // - - - - - - - 2nd/3rd byte length of message - - - - - - - - -
        uint8_t signature_ClientsNonce[255];     //signature of clients nonce       (signLength: 70-72 bytes)
        size_t nonceSig_length = sign(peer_nonce,NONCE_SIZE,signature_ClientsNonce); //returns size of signature

        buf[1+offset] = (nonceSig_length >> 8) & 0xff;              
        buf[2+offset] = nonceSig_length & 0xff;                     
    

    // - - - - - - - message - - - - - - - - -
        offset += 3;
        memcpy(buf+offset,signature_ClientsNonce,nonceSig_length);
        offset += nonceSig_length;
        pkt_length += 3 + nonceSig_length;


        //length of original buffer we initially skipped 
        buf[1] = ((pkt_length - 3) >> 8) & 0xff;      //-3 to only get length of message 
        buf[2] = (pkt_length - 3) & 0xff;               
    
        state_sec = SERVER_KEY_EXCHANGE_REQUEST_AWAIT;

        return pkt_length;


    }
    case CLIENT_KEY_EXCHANGE_REQUEST_SEND: {
        print("SEND KEY EXCHANGE REQUEST");

        /* Insert Key Exchange Request sending logic here */


        /* Already Done For US: 

        1)generate public/private key pair
        2) create certificate in same format (0xA0)
        3) client will self-sign public key using its own private key
        
        */

        unsigned int offset = 0;
        //prepare Key Exchange Request TLV packet 

        buf[0] = KEY_EXCHANGE_REQUEST; // type

        //length UNKNOWN CURRENTLY - SKIP buf[1] and buf[2]

//- - - - - - - - - CERTIFICATE (TLV already created) - - - - - - - - -  
        offset += 3;
        memcpy(buf+offset,certificate,cert_size); //put certificate where it needs to go
        offset += cert_size;

// - - - - - - - - - NONCE SIGNATURE - - - - - - - - - - - - - - - - - - - - 
        buf[0+offset] = NONCE_SIGNATURE_KEY_EXCHANGE_REQUEST; //type

        //sign the server’s nonce with its (client) private key.     ec_priv_key changes based on server/client
        uint8_t server_signed_Nonce[255];       
        size_t nonceSig_length = sign(peer_nonce,NONCE_SIZE,server_signed_Nonce);     


        //NOTE: PEER NONCE CURRENTLY ALL ZERO - FIX THIS 


         //debugging
        // print("SERVER NONCE: ");
        // print_nonce(peer_nonce, NONCE_SIZE);
        // print("Nonce Signature: ");
        // print_hex(server_signed_Nonce, nonceSig_length); 
        

        //length 
        buf[1+offset] = (nonceSig_length >> 8) & 0xff;              
        buf[2+offset] = nonceSig_length & 0xff;                     
        offset += 3;

        //Message
        memcpy(buf+offset, server_signed_Nonce,nonceSig_length); //put server signed nonce in buffer 
        offset += nonceSig_length;

        //go back to initial key exchange request length      (forcing 2 byte value )

        buf[1] = ((offset-3) >> 8) & 0xff;      
        buf[2] =  (offset-3) & 0xff;           

        //we have servers public key and our own. now we can derive symmetric shared secret using diffie-hellman.
        //  -Using HKDF, generate 2 other keys from shared secret: 
        //      -2 keys:ENC key, MAC key.    (These keys have their info strings as ENC and MAC respectively. Keep the salt empty)


        derive_secret();   //ECDH: allows 2 parties to share secret over insecure channel (generate ECDH shared secret)
        derive_keys();     //Derive ENC key and MAC key using HKDF SHA-256

        print("CLIENT: SEND KEY EXCHANGE REQUEST COMPLETE... GOING TO NEXT STATE");

 


        state_sec = CLIENT_FINISHED_AWAIT;
        return offset;        //offset essentially the same as length of packet
    }
    case SERVER_FINISHED_SEND: {
        print("SEND FINISHED");

        /* Insert Finished sending logic here */

        //FINISHED MESSAGE 
        unsigned int finished_pkt_length = 3; //finished pkt length constant

        buf[0] = FINISHED; //type 
        //length
        buf[1] = 0x00;
        buf[2] = 0x00;
        //message - DNE

        state_sec = DATA_STATE;
        return finished_pkt_length;
    }
    case DATA_STATE: {
        /* Insert Data sending logic here */
        unsigned int offset = 0; //offset equivalent to pkt_size

        uint8_t IV_msg[IV_SIZE];  //create buffers for IV and cipherText
        uint8_t cipherText[MAX_CIPHERTEXT_SIZE];
        uint8_t plainText[MAX_PLAINTEXT_SIZE];   //todo: max_payload or max plaintext??


        //TODO: diff between MAX_PLAINTEXT_SIZE and MAX_PAYLOAD_SIZE

        ssize_t plainText_Size = input_io(plainText,MAX_PLAINTEXT_SIZE); //get data from stdin and put into 'plainText'
        size_t cipherText_size = encrypt_data(plainText, plainText_Size, IV_msg, cipherText); //get IV and cipherText




// - - - - - - - DATA  - - - - - - - - - - - - - -

        buf[0] = DATA; //type 
        //LENGTH CURRENTLY UNKNOWN - SKIP FOR NOW buf[1] buf[2]

    // - - - - - - INITIALIZATION VECTOR  - - - - - - 

        buf[3] = INITIALIZATION_VECTOR; // type
    
        buf[4] = 0x00;  //length
        buf[5] = IV_SIZE;

        //message
        offset += 6;
        memcpy(buf+offset,IV_msg,IV_SIZE); //copy randomly generated IV num into buffer
        offset += IV_SIZE;

    // - - - - - - CIPHERTEXT  - - - - - - 
        buf[0+offset] = CIPHERTEXT; //type

        buf[1+offset] =  ((cipherText_size) >> 8) & 0xff;          //get length from encrypt_data func 
        buf[2+offset] = cipherText_size & 0xff; 
        offset += 3;

        //message
        memcpy(buf+offset, cipherText,cipherText_size);
        offset += cipherText_size;


    //- - - - - - Message Authentication Code (MAC)  - - - - - -
        buf[0+offset] = MESSAGE_AUTHENTICATION_CODE; // type

        buf[1+offset] = 0x00; //length
        buf[2+offset] = MAC_SIZE;
        offset += 3;

        //message

        //get appended IV + cipherText
        uint8_t IV_and_cipherText[IV_SIZE + MAX_CIPHERTEXT_SIZE];
        memcpy(IV_and_cipherText, IV_msg, IV_SIZE);  //copy IV_msg into buffer
        memcpy(IV_and_cipherText + IV_SIZE, cipherText, cipherText_size); //copy cipherText into buffer


        print("Sending IV+CIPHERTEXT(doing HMAC on): \n");
        print_hex(IV_and_cipherText,IV_SIZE+cipherText_size);

        uint8_t hmac_digest[32]; //create hmac_digest buffer that hmac() will place digest into
        hmac(IV_and_cipherText,IV_SIZE + cipherText_size,hmac_digest); //q: mac_key not defined?? but hmac() works??? 


        

        print("Sending HMAC DIGEST: \n");
        print_hex(hmac_digest,32);


        memcpy(buf+offset,hmac_digest,MAC_SIZE);
        offset += MAC_SIZE;


        //fill buf[1] and buf[2] with proper length
        buf[1] = ((offset-3) >> 8) & 0xff;     
        buf[2] =  (offset-3) & 0xff;           

        // PT refers to the amount you read from stdin in bytes
        // CT refers to the resulting ciphertext size
        // fprintf(stderr, "SEND DATA PT %ld CT %lu\n", stdin_size, cip_size); 

        return offset;
    }
    default:
        return 0;
    }
}
//clear_recv_buf()
    //-output_sec      //// Output contents.... output(node->pkt.payload, ntohs(node->pkt.length));

    //"output_sec is where you receive such a buffer and must reverse engineer its contents"
void output_sec(uint8_t* buf, size_t length) {
    // // This passes it directly to standard output (working like Project 1)
    // return output_io(buf, length);

    switch (state_sec) {
    case SERVER_CLIENT_HELLO_AWAIT: {             //server gets client hello from client
        if (*buf != CLIENT_HELLO)     //if unexpected recv msg, exit with code 4
            exit(4);

        print("RECV CLIENT HELLO");

        /* Insert Client Hello receiving logic here */     //ERROR HANDLING

//- - - - - - - - -length correct size? - - - - - - - - -
        size_t clienthello_Size = (buf[1] << 8) | buf[2];     
        if (clienthello_Size != 35){
            print("CLIENTHELLO SIZE - WRONG SIZE");
            exit(4);
        }
        //print size - clienthello_Size
        buf += 3;

//- - - - - - - - -Nonce Properly Received?- - - - - - - - - - - - - -
        if (*buf != NONCE_CLIENT_HELLO){   //type
            exit(4);
        }
        size_t nonce_Size = (buf[1] << 8) | buf[2];   //length     
        if (nonce_Size != NONCE_SIZE){
            print("NONCE SIZE - WRONG SIZE");
            exit(4);
        }
        buf += 3;


        //copy sent client generated nonce into server peer_nonce     (preparing for server hello)     
        memcpy(peer_nonce,buf,NONCE_SIZE);

        //seeing nonce we received 
        // print("SERVER - peer nonce");
        // print_nonce(peer_nonce,nonce_Size);
        // print("\n");
    
        print("CLIENT HELLO PROPERLY RECEIVED - GOING TO OTHER STATE NOW");


        state_sec = SERVER_SERVER_HELLO_SEND;
        break;
    }
    case CLIENT_SERVER_HELLO_AWAIT: {    //client gets server hello from server

    //receive servers TLV and reverse engineer it
        if (*buf != SERVER_HELLO)
            exit(4);

        print("RECV SERVER HELLO");

          /* Insert Server Hello receiving logic here */
// - - - - - - - - - NONCE - - - - - - - - - - - - - - - - - - - - -
        buf += 3; 
        if (*buf != NONCE_SERVER_HELLO){
            print("didn't receive nonce server hello ");
            exit(4);
        }

        size_t nonce_ServerSize = (buf[1] << 8) | buf[2];     
        if (nonce_ServerSize != NONCE_SIZE){
            print("NONCE SERVER SIZE - WRONG SIZE");
            exit(4);
        }
        buf += 3;   
        memcpy(peer_nonce,buf,NONCE_SIZE);      // copy nonce into peer nonce... so future state peer_nonce isn't all zeros.

        buf += NONCE_SIZE;

// - - - - - - - - CERTIFICATE - - - - - - - - - - - - - - - - -

        if (*buf != CERTIFICATE) {  
            print("didn't receive CERTIFICATE");
            exit(4);
        }
        buf += 3;
        //PUBLIC KEY
        
        if (*buf != PUBLIC_KEY) {      //type
            print("didn't receive PUBLIC KEY");
            exit(4);
        }
        // buf += 1;
        uint16_t public_key_length = (buf[1] << 8) | buf[2];   //length    
        buf += 3; 

        //message 
        uint8_t server_public_key[public_key_length];      
        memcpy(server_public_key,buf,public_key_length); 

        load_peer_public_key(server_public_key,public_key_length); //buf currently at public_key message; 'ec_peer_public_key' READY
 
        buf += public_key_length;
 
        
//- - - - - - - - - - - - - - - - - CERTIFICATE - SIGNATURE  - - - - - - - - - - - - - - - -

        if (*buf != SIGNATURE) {    //type 
            print("didn't receive SIGNATURE");
            exit(4);
        }

        uint16_t signature_length = (buf[1] << 8) | buf[2];   //length    
        buf += 3; 

        //copy message into signature
        uint8_t signature[signature_length];    
        memcpy(signature,buf,signature_length); 

        buf += signature_length;     

//- - - - - - - - - - - - - - - - - NONCE SIGNATURE - - - - - - - - - - - - - - - - -
        if (*buf != NONCE_SIGNATURE_SERVER_HELLO) {    //type 
            print("didn't receive NONCE_SIGNATURE");
            exit(4);
        }

        //need nonce_signature and nonce_signature_length.... 
        uint16_t nonce_signature_length = (buf[1] << 8) | buf[2];   //length    
        buf += 3; 

        //copy message into nonce_signature
        uint8_t nonce_signature[nonce_signature_length];    
        memcpy(nonce_signature,buf,nonce_signature_length);  //buf currently at message portion 
        buf += nonce_signature_length;   

// - - - - - - -  - -VERIFY - - - - - - - - - - -



//1)  verify() for certificate: pass public key(not certificate), signature, ca public key 
//goal: certificate indeed signed by CA. 

        //verify signature in the cert with public key of CA 
        if (verify(server_public_key,public_key_length,signature, signature_length, ec_ca_public_key) != 1){
            // print("CLIENT: FAILED TO VERIFY CERTIFICATE");
            fprintf(stderr,"badcert: CLIENT failed to verify certificate\n");
            exit(1); //if signature fails to verify, exit with status 1 
        }
        

//2) verify() for nonce signatures: pass nonce, nonce signature, peer public key
//goal: client nonce indeed signed by server

       //verify nonce signature in server hello message with public key in servers certificate   
       if (verify(nonce,NONCE_SIZE,nonce_signature,nonce_signature_length,ec_peer_public_key) != 1) {
            fprintf(stderr,"badpriv: CLIENT failed to verify nonce\n");
            exit(2);      //If the signature fails to verify, exit with status 2
       }
       

        print("VERIFICATION COMPLETE ");

        state_sec = CLIENT_KEY_EXCHANGE_REQUEST_SEND;
        break;


    }
    case SERVER_KEY_EXCHANGE_REQUEST_AWAIT: {
        if (*buf != KEY_EXCHANGE_REQUEST) {
            print("SERVER: didn't receive KEY_EXCHANGE_REQUEST");
            exit(4);
        }
            

        print("RECV KEY EXCHANGE REQUEST");
        /* Insert Key Exchange Request receiving logic here */

         /*verify(data,size,signature,sig_size,authority)
            data: data whose signature needs verification.
            signature: signature to verify.
            authority: The public key of the authority used to verify the signature.
        */

        //input validation first

//- - - - - - - - - -CERTIFICATE - - - - - - - - - - - - 

        buf += 3;    
        if (*buf != CERTIFICATE) {      //type 
            print("SERVER: didn't receive CERTIFICATE");
            exit(4);
        }
        buf += 3;      //skip type + length
        
        //MESSAGE 
    //- - - - - - PUBLIC KEY - - - - - - - -
        if (*buf != PUBLIC_KEY) {
            print("SERVER: didn't receive CERTIFICATE-PUBLICKEY");
            exit(4);
        }
        

        uint16_t client_public_key_length = (buf[1] << 8) | buf[2];   //length    
        buf += 3; 

        //message         
        uint8_t client_public_key[client_public_key_length];     //self-signed clients public key   
        memcpy(client_public_key,buf,client_public_key_length); 

        load_peer_public_key(client_public_key,client_public_key_length); //buf currently at public_key message; 'ec_peer_public_key' READY
        buf += client_public_key_length;

    //- - - - - - - - - - - - - - - - - CERTIFICATE - SIGNATURE  - - - - - - - - - - - - - - - -

        if (*buf != SIGNATURE) {    //type 
            print("SERVER: Didn't Receive SIGNATURE");
            exit(4);
        }
        uint16_t signature_length = (buf[1] << 8) | buf[2];   //length    
        buf += 3; 

        //copy message into signature
        uint8_t signature[signature_length];    
        memcpy(signature,buf,signature_length); 
        buf += signature_length; 

    //- - - - - - - - - - - - - NONCE SIGNATURE - - - - - - - - - - - - 
        if (*buf != NONCE_SIGNATURE_KEY_EXCHANGE_REQUEST) {    //type 
                print("SERVER: Didn't Receive NONCE_SIGNATURE");
                exit(4);
        }

        uint16_t nonce_signature_length = (buf[1] << 8) | buf[2];   //length    
        buf += 3; 

        //copy message into signature
        uint8_t nonce_signature[nonce_signature_length];    
        memcpy(nonce_signature,buf,nonce_signature_length); 
        buf += nonce_signature_length; 

//- - - - - - - - - - - - - - VERIFICATION - - - - - - - - - - - - - -

        //1) Server will verify if certificate was indeed self-signed (by client)       
        //  how?: use client public key 'ec_peer_public_key' to decrypt signature

       //make sure self-signed: so using client public key to decrypt signature. that's what self-signed means 
        if (verify(client_public_key,client_public_key_length,signature,signature_length,ec_peer_public_key) != 1){
            // print("CLIENT: FAILED TO VERIFY CERTIFICATE");
            fprintf(stderr,"badcert: CLIENT failed to verify certificate\n");
            exit(1); //if signature fails to verify, exit with status 1 

        }

        //debugging
        // print("SERVER NONCE: ");
        // print_nonce(nonce, NONCE_SIZE);
        // print("Nonce Signature: ");
        // print_hex(nonce_signature, nonce_signature_length);
        // print("Nonce Signature: ");
        // print_public_key("Client Public Key", ec_peer_public_key);


        //2) Server will verify if server nonce indeed signed by client.

        if (verify(nonce,NONCE_SIZE,nonce_signature,nonce_signature_length,ec_peer_public_key) != 1){              //TODO: is peer_nonce updating?            
            // print("CLIENT: FAILED TO VERIFY SERVER NONCE SIGNED BY CLIENT");
            fprintf(stderr,"badcert: CLIENT failed to verify server nonce signature\n");
            exit(2); //if signature fails to verify, exit with status 12

        }

      // 3)We have client’s public key and our own. We can now derive symmetric shared secret using Diffie-Hellman.
      //     Using HKDF, generate two other keys from the shared secret: an ENC key and a MAC key.

        derive_secret();
        derive_keys();


        print("SERVER: KEY EXCHANGE REQUEST COMPLETE");



        state_sec = SERVER_FINISHED_SEND;
        break;
    }
    case CLIENT_FINISHED_AWAIT: {
        if (*buf != FINISHED)
            exit(4);

        print("RECV FINISHED");

        state_sec = DATA_STATE;
        break;
    }
    case DATA_STATE: {
        if (*buf != DATA)
            exit(4);

        /* Insert Data receiving logic here */
        
        //buf[1] and buf[2] lengths not important
        buf += 3;
        if (*buf != INITIALIZATION_VECTOR) {
            print("OUTPUT: IV not received");
            exit(4);
        }

        size_t IV_len = (buf[1] << 8) | buf[2];     
        if (IV_len != IV_SIZE){
            print("OUTPUT: IV - WRONG SIZE");
            exit(4);
        }
        buf +=3;

        //copy IV_message into buffer
        uint8_t IV_message_received[IV_len];
        memcpy(IV_message_received,buf,IV_len);
        buf += IV_len;

        //- - - - - - CIPHERTEXT - - - - - - - -
        if (*buf != CIPHERTEXT){
            print("OUTPUT: CIPHERTEXT not received");
            exit(4);
        }

        //cipher text len
    
        size_t cipherText_size_received = (buf[1] << 8) | buf[2];     
        // if (CIPHERTEXT_len != NONCE_SIZE){
        //     print("OUTPUT: CIPHERTEXT - WRONG SIZE");
        //     exit(4);
        // }
        buf +=3;

        //copy CIPHERTEXT_message into buffer
        uint8_t cipherText_received[cipherText_size_received];
        memcpy(cipherText_received,buf,cipherText_size_received);
        buf += cipherText_size_received;

        //- - - - - - - -MAC - - - - - - - - - - - -
        if (*buf != MESSAGE_AUTHENTICATION_CODE){
            print("OUTPUT: MAC not received");
            exit(4);
        }

        //mac len
        size_t HMAC_len_received = (buf[1] << 8) | buf[2];    
        if (HMAC_len_received != MAC_SIZE){
            print("OUTPUT: MAC - WRONG SIZE");
            exit(4);
        }
        buf +=3;

        //copy MAC_message into buffer
        uint8_t HMAC_message[HMAC_len_received];
        memcpy(HMAC_message,buf,HMAC_len_received);
        buf += HMAC_len_received;


//- - - - - - - - - VERIFICATION - - - - - - - - - -
    //1) calculate HMAC digest of received IV+ciphertext
    //  if digest != ( MAC code in received data message (exact memory comparison) ) 
    //      exit (3)

     //get appended IV + cipherText
        uint8_t IV_and_cipherText_received[IV_SIZE + MAX_CIPHERTEXT_SIZE];
        memcpy(IV_and_cipherText_received, IV_message_received, IV_SIZE);  //copy IV_msg into buffer
        memcpy(IV_and_cipherText_received + IV_SIZE, cipherText_received, cipherText_size_received); //copy cipherText into buffer


        //debugging on 
        print("Received IV+CIPHERTEXT(doing HMAC on): \n");
        print_hex(IV_and_cipherText_received,IV_SIZE+cipherText_size_received);

        uint8_t newlyCalculated_hmac_digest[32]; //create hmac_digest buffer that hmac() will place digest into
        hmac(IV_and_cipherText_received,IV_SIZE + cipherText_size_received,newlyCalculated_hmac_digest);  

        
        //exact memory comparison

        //q: why they not equal?? 

        print("OUTPUT: NEWLY CALCULATED HMAC DIGEST: \n");
        print_hex(newlyCalculated_hmac_digest,MAC_SIZE);

        print("OUTPUT: RECEIVED HMAC DIGEST: \n");
        print_hex(HMAC_message,MAC_SIZE);



        //calculating to diff hmac even though results getting read in properly??? 

        if (memcmp(newlyCalculated_hmac_digest,HMAC_message,MAC_SIZE) != 0) {
            print("OUTPUT: newly digest calculated not equal to received digest");
            exit(3);

        }



    //2) Decrypt the ciphertext using the IV and output it to standard output.

    uint8_t plaintext[cipherText_size_received]; // buffer for plaintext decrypt data will store info into
    size_t plaintext_size = decrypt_cipher(cipherText_received, cipherText_size_received, IV_message_received, plaintext); //decrypt_data


    output_io(plaintext, plaintext_size);   //output to stdout

    print("OUTPUT: SUCCESSFULLY OUTPUTTED. ALL STATES COMPLETE ");






        // PT refers to the resulting plaintext size in bytes
        // CT refers to the received ciphertext size
        // fprintf(stderr, "RECV DATA PT %ld CT %hu\n", data_len, cip_len);
        break;
    }
    default:
        break;
    }
}
