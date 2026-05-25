/******************************************************
 *
 * icmpmon.c - Monitor ICMP messages received
 *
 * usage: icmpmon
 *
 * icmpmon displays the source IP address, hostname and the ICMP
 * message type on the statndard out, each time an ICMP message
 * arrives for the node on which it is executed.
 *
 * Jay Manamperi <rohan.manamperi@gmail.com>
 *
 ******************************************************/

#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in_systm.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netdb.h>

main(argc, argv)
int argc;
char **argv;
{
	char *prog;		/* Pointer to basename of this program */

	int s;			/* Socket descriptor */
	int len;		/* Number of bytes read by recvfrom() */
	int fromlen;	/* Len. of the sockaddr_in structure used by recvfrom() */
	int iphdrlen;	/* Length of the IP header before the ICMP header */
	int icmplen;	/* ICMP message length, without the preceding IP header */

	char buf[500];	/* Buffer into which recvfrom() puts data */

	struct protoent	*proto;			/* Pointer returned by getprotobyname() */
	struct hostent *hostentry;		/* Pointer returned by gethostbyaddr() */

	char *hostname;	/* Hostname of the source IP address */

	struct sockaddr_in sa_in, *from;	/* Structure and pointer used by */
										/* recvfrom(), for storing the */
										/* source IP address of the msg */

	struct ip *iph;					/* IP header pointer */
	struct icmp *icmphdr;			/* ICMP header pointer */

	char *msgdes;	/* ICMP message type description */


	/***************END OF DECLARATIONS ****************/

	/* Extract the basename of this program, cutting off any preceding
	 * path.
	 */
	prog = *argv;
	if (strrchr(*argv, '/') != NULL) prog = strrchr(*argv, '/') + 1;

	/* Only root should run this.
	 */
	 if (geteuid() != 0)
	 {
		fprintf(stderr, "%s: You should be root or this program ", prog);
		fprintf(stderr, "should be SUID'ed to root to run\n");
		exit(1);
	}

	/* Get the protocol number for ICMP, as usually found in
	 * /etc/protocols file.
	 */
	if ((proto = getprotobyname("icmp")) == 0)
	{
		fprintf(stderr, "%s: protocol \"icmp\" unknown to this system\n",
				prog);
		exit (1);
	}

	/* Create a raw socket for ICMP.
	 */
	if ((s = socket(AF_INET, SOCK_RAW, proto->p_proto)) < 0)
	{
		fprintf(stderr, "%s: error in socket\n", prog);
		perror(prog);
		exit (1);
	}

	/* Initialize pointer 'from' to point at the structure.
	 */
	from = &sa_in;

	/* The size of a structure sockaddr or sockaddr_in. This is passed
	 * to recvfrom().
	 */
	fromlen = sizeof(struct sockaddr);

	/* Enter an infinite loop, displaying details about any received
	 * ICMP messages.
	 */
	for (;;)
	{
		/* Read an ICMP message.
		 */
		if ((len = recvfrom(s, buf, 200, 0,
				(struct sockaddr *)from, &fromlen)) < 0)
		{
			fprintf(stderr, "%s: error in recvfrom\n", prog);
			perror(prog);
		}

		/* What is given in buf by recvfrom() begins with
		 * an IP header.
		 */
		iph = (struct ip *)buf;

		/* Convert IP header length to bytes.
		 */
		iphdrlen = iph->ip_hl << 2;

		/* What is remaining after the IP header must be
		 * at least an ICMP header.
		 */
		if (len < iphdrlen + ICMP_MINLEN)
		{
			fprintf(stderr, "%s: packet too short: %d/%d\n", len,
					iphdrlen + ICMP_MINLEN);
		}

		/* Access the ICMP header.
		 */
		icmphdr = (struct icmp *)(buf + iphdrlen);

		/* Assign a description to the ICMP type, depending
		 * on defenitions found in netinet/ip_icmp.h file.
		 */
		msgdes = "(UNDEFINED)";
		switch (icmphdr->icmp_type)
		{
			case ICMP_ECHOREPLY:
					msgdes = "Echo Reply";
					break;

			case ICMP_UNREACH:
					msgdes = "Destination Unreachable";
					break;

			case ICMP_SOURCEQUENCH:
					msgdes = "Source Quench (Packets lost)";
					break;

			case ICMP_REDIRECT:
					msgdes = "Redirect (Shorter route)";
					break;

			case ICMP_ECHO:
					msgdes = "Echo Request";
					break;

			case ICMP_TIMXCEED:
					msgdes = "Time Exceeded";
					break;

			case ICMP_PARAMPROB:
					msgdes = "Parameter problem (Bad IP header)";
					break;

			case ICMP_TSTAMP:
					msgdes = "Timestamp Request";
					break;

			case ICMP_TSTAMPREPLY:
					msgdes = "Timestamp Reply";
					break;

			case ICMP_IREQ:
					msgdes = "Information Request";
					break;

			case ICMP_IREQREPLY:
					msgdes = "Information Reply";
					break;

			case ICMP_MASKREQ:
					msgdes = "Address Mask request";
					break;

			case ICMP_MASKREPLY:
					msgdes = "Address Mask reply";
					break;
		}

		/* Get the host name of the source IP address.
		 */
		if ((hostentry = gethostbyaddr((char *)&(from->sin_addr.s_addr),
				sizeof(from->sin_addr.s_addr), AF_INET)) == NULL)
		{
			hostname = "";
		}
		else
		{
			hostname = hostentry->h_name;
		}

		/* Print details on standard out.
		 */
		printf("ICMP msg from %s (%s)\ttype %d - '%s'\n",
				inet_ntoa (from->sin_addr), hostname,
				icmphdr->icmp_type, msgdes);
	}
}
