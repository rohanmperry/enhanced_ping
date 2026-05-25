/***********************************************************
 *
 * eping.c - Do an 'enhanced' ping on an internet host
 *
 * Usage: eping [-l <login_name>] [-p <password>] [-e <eping_port>]
 *				(<host_name>|<ip_address>) <shell_command>
 *
 * eping uses an Internet Control Message Protocol (ICMP) "Echo Request"
 * packet to 'hide' a shell command and pass it through a fire-wall
 * that allows only ICMP Echo Request packets to pass through.
 *
 * The destination must run the epingd daemon to listen to these
 * clandastine ICMP Echo Request packets and execute the commands
 * hidden in them.
 *
 * <login_name> is the user name underwhich you want the remote host
 * to execute your command. If not specified, it defaults to your current
 * login on localhost. A <login_name> longer than USERMAX (defined in
 * eping.h) will be truncated without a warning.
 *
 * <password> is the password of the relevant login name on remote host.
 * If not specified, eping prompts for the password on the standard-in,
 * with echo disabled. A <password> longer than PASSMAX (defined in eping.h)
 * will be truncated without a warning.
 *
 * <eping_port> is the eping port number, any integer between 0 and
 * 4294967295. If not specified, it defaults to 19961224. Since eping uses
 * the data area of an ICMP Echo Request packet, the eping port number
 * stored as an integer at the beginning of the data is used by epingd to
 * identify packets meant for itself. If some other ICMP Echo Request
 * packet (for instance, a packet sent out by ping) happens to have the
 * same bit pattern as the eping port number, it can be mistaken for an
 * eping packet. In this case, change the eping port number on eping as
 * well as on epingd. Different port numbers can also be used to run
 * two or more epingd daemons on a single host.
 *
 * <host_name> is a valid host found in /etc/hosts file or any naming
 * service that may be running. This is the remote host on which you want
 * to execute a command.
 *
 * <ip_address> is the IP address, specified in dot notation form, of
 * the above mentioned host. This could be used instead of <host_name>.
 *
 * <shell_command> is any bourne shell command. epingd running on the remote
 * host will execute this using /bin/sh. Keep the length of the command at
 * or under COMDMAX (defined in eping.h) characters. Anything longer than
 * that will be truncated without a warning.
 *
 * epingd daemon running on the remote system will set the user ID, primary
 * group ID and the secondary group ID's for the <login_nane> on that system,
 * before starting /bin/sh to run <shell_command>. It will also set the
 * directory to the home directory of <login_name> on that system.
 *
 * epingd reinitializes the environment to contain 4 variables for /bin/sh:
 * PATH, LOGNAME, HOME and DISPLAY. PATH is set to a fixed '/bin:/usr/bin:
 * /usr/openwin/bin'. LOGNAME is set to <login_name>. HOME is set to the
 * home directory of <login_name> on that system. And DISPLAY is set to
 * '<ip_address>:0', where <ip_address> is the IP address of the system on
 * which 'eping' was run.
 *
 * Since most fire-walls restrict only inward bound connections, and allow
 * ICMP Echo Request packets to go in, you can use eping to send a command
 * that would start a client on the remote host and get access to that host.
 * For instance, passing an 'xterm' command on to the other side through
 * a fire-wall that blocks telnet sessions from the out-side, but lets you
 * 'ping' the other side, will bring up an xtem from the remote system on
 * your screen. (You must be running X Windows for this.) This will be as
 * good as telnet. The full eping command will look something like this:
 *
 * eping -l john -p qwerty sirius "/usr/openwin/bin/xterm"
 *
 * Bugs: eping does not indicate, in any way, whether the command was
 * successfully executed on the remote host. It sends the packet out and
 * exits. On the other hand, epingd too does not send any message back
 * indicating what happened there. Since ICMP packets are datagrams, some-
 * times the packet may not be delivered at all. And sometimes, if a packet
 * is delivered more than once (which is a possibility in datagrams), epingd
 * will execute that command more than once. In essence, eping and epingd
 * do not have any safeguards for the unreliability of the underlying ICMP
 * protocol.
 *
 * see also the remarks at the beginning of epingd.c.
 *
 *
 * Jay Manamperi <rohan.manamperi@gmail.com>
 *
 ***********************************************************/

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
#include <arpa/inet.h>
#include <sys/time.h>
#include <pwd.h>
#include <termios.h>

# include "../include/eping.h"

main(argc, argv)
int argc;
char **argv;
{
	char *prog;				/* Pointer to basename of this program */
	char usage[300];		/* Usage string */

	extern char *optarg;	/* Used by getopt() */
	extern int optind;		/* used by getopt() */
	int c;			/* Returned by getopt() */
	char *logname;			/* raw -l argument */
	char *passwd;			/* raw -p argument */
	unsigned long eport;	/* -e argument converted through atol() */
	char *host;				/* raw host or host IP address argument */
	char *command;			/* raw shell command argument */
	char passline[PASSMAX + 2];	/* Password read from stdin */

	int s;			/* Socket descriptor */
	int len;		/* Number of bytes sent by sendto() */
	int destlen;	/* Len. of the sockaddr_in structure used by sendto() */
	int iphdrlen;	/* Length of the IP header before the ICMP header */
	int icmplen;	/* ICMP message length, without the preceding IP header */

	struct passwd *pwd;	/* Pointer returned by getpwuid() */

	char buf[PACKMAX];	/* Buffer from which sendto() reads data */
	int buflen;			/* Lenght of the used part of the above buffer */

	struct protoent	*proto;		/* Pointer returned by getprotobyname() */
	struct hostent *hostentry;	/* Pointer returned by gethostbyname() */

	unsigned long	destaddr;	/* Integer IP address of the remote host */
	char *hostname;				/* Hostname of the source IP address */

	struct sockaddr_in sa_in, *dest;/* Structure and pointer used by
									 * sendto(), for storing the destination
									 * IP address of the msg */

	struct ip *iph;			/* IP header pointer */
	struct icmp *icmphdr;	/* ICMP header pointer */

	struct epinghdr *eph;	/* EPING header pointer. Structure defined
							 * in eping.h */
		
	struct termios tm, *tmodes;	/* Used by tcgetattr() and tcsetattr() to
								 * to disable the echo when prompting for
								 * the password */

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
	
	/* Prepare the usage string.
	 */
	strcpy(usage, "usage: ");
	strcat(usage, prog);
	strcat(usage, " [-l <login_name>] [-p <password>]\n");
	strcat(usage, "\t\t[-e <eping_port>] (<host_name>|<ip_address>)\n");
	strcat(usage, "\t\t<shell_command>");

	/* Initialize command line option variables before
	 * processing the command-line options.
	 */
	logname = "\0";
	passwd = "\0";
	eport = DEFPORT;

	/* Process the options
	 */
	while ((c = getopt(argc, argv, "l:p:e:")) != -1)
	{
		switch (c)
		{
			case 'l':
				logname = optarg;
				break;
			case 'p':
				passwd = optarg;
				break;
			case 'e':
				eport = (unsigned long)atol(optarg);
				break;
			case '?':
				fprintf(stderr, "%s: %s\n", prog, usage);
				exit(1);
		}

	}

	/* After processing the options, there should be 2 more arguments
	 * left in the command line...
	 */
	if ((argc - optind) != 2)
	{
		fprintf(stderr, "%s: incorrect number of mandatory arguments\n",
				prog);
		fprintf(stderr, "%s: %s\n", prog, usage);
		exit(1);
	}

	/* ...host and shell command.
	 */
	host = *(argv + optind);
	command = *(argv + optind + 1);

	/* If login name was not specified in the command line,
	 * get the login name underwhich this program is running.
	 */
	if (*(logname) == '\0')
	{
		if ((pwd = getpwuid(getuid())) == NULL)
		{
			fprintf(stderr, "%s: cannot get current login name. ", prog);
			fprintf(stderr, "Use -l option\n");
			exit (1);
		}
		logname = pwd->pw_name;
	}

	/* If password is not specified in the command line,
	 * prompt for it.
	 */
	if (*(passwd) == '\0')
	{
		printf("Enter %s's password on %s [%d chr max]: ",
				logname, host, PASSMAX - 1);
		fflush(stdout);

		/* Disable echo on stdin, if possible.
		 */
		tmodes = &tm;
		if (tcgetattr(0, tmodes) != -1)
		{
			tmodes->c_lflag &= ~ECHO;

			/* Ignore the returned value. Even if it fails
			 * continue.
			 */
			tcsetattr(0, TCSAFLUSH, tmodes);
		}
		else
		{
			tmodes = NULL;
		}

		/* Read at most PASSMAX characters from stdin.
		 */
		if (fgets(passline, PASSMAX, stdin) == NULL)
		{
			fprintf(stderr, "%s: could not read pasword from stdin\n", prog);
			exit(1);
		}

		/* Enable echo on stdin, if disabled above.
		 */
		if (tmodes != NULL)
		{
			/* Print a new-line, since echo was off, the new-line
			 * after typing the passwd was not echoed.
			 */
			printf("\n");
			tmodes->c_lflag |= ECHO;

			/* Ignore the returned value. Even if it fails
			 * continue.
			 */
			tcsetattr(0, TCSAFLUSH, tmodes);
		}

		/* Surpress the new-line
		 */
		if (passline[strlen(passline) - 1] == '\n')
		{
			passline[strlen(passline) - 1] = '\0';
		}

		passwd = passline;
	}

	/* Assume the host is specified in dot notation and call inet_addr()
	 * to convert it. If that doesn't work, then assume it's a name and
	 * call gethostbyname() to find the address.
	 */
	if ((destaddr = inet_addr(host)) == (unsigned long)-1)
	{
		if ((hostentry = gethostbyname(host)) == NULL)
		{
			fprintf(stderr, "%s: unknown host %s\n", prog, host);
			exit(1);
		}

		/* Use memcpy to copy the address in a character array to
		 * integer destaddr.
		 */
		memcpy((char *)&destaddr, hostentry->h_addr, hostentry->h_length);
	}

	/* Get the protocol number for ICMP, found in /etc/protocol
	 * file or any nameservice that may be running.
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

	/* Initialize pointer dest to point at the structure, and initialize
	 * the structure.
	 */
	dest = &sa_in;
	memset((char *)dest, 0, sizeof(sa_in));

	/* The size of a structure sockaddr or sockaddr_in. This is passed
	 * to sendto().
	 */
	destlen = sizeof(struct sockaddr);

	/* Fill in the details in to dest structure.
	 */
	dest->sin_family = AF_INET;
	dest->sin_addr.s_addr = destaddr;

	/* Fill in the details in icmp header structure.
	 */
	memset(buf, 0, sizeof(buf));
	icmphdr = (struct icmp *)buf;
	icmphdr->icmp_type = ICMP_ECHO;
	icmphdr->icmp_code = 0;
	icmphdr->icmp_cksum = 0;		/* Set it to 0 now */
	icmphdr->icmp_id = getpid();	/* Imitate 'ping', though
									 * this has no effect! */
	icmphdr->icmp_seq = 0;			/* Any value. No effect on eping */

	/* Skip the ICMP header to access EPING header and fill
	 * in the details.
	 */
	eph = (struct epinghdr *)(buf + ICMP_MINLEN);
	eph->port = eport;

	/* If the strings are longer than the MAX values,
	 * truncate them.
	 */
	strncpy(eph->user, logname, USERMAX);
	*(eph->user + USERMAX - 1) = '\0';
	strncpy(eph->passwd, passwd, PASSMAX);
	*(eph->passwd + PASSMAX - 1) = '\0';

	/* Skip the ICMP header and EPING header to copy the
	 * command.
	 */
	strncpy(buf + ICMP_MINLEN + sizeof(struct epinghdr), command, COMDMAX);
	*(buf + ICMP_MINLEN + sizeof(struct epinghdr) + COMDMAX - 1) = '\0';

	/* Calculate the final used length of the buffer.
	 * One is added for the NULL character at the end
	 * of the command string.
	 */
	buflen = ICMP_MINLEN + sizeof(struct epinghdr) +
			strlen(buf + ICMP_MINLEN + sizeof(struct epinghdr)) + 1;

	/* Calculate the ICMP checksum, now the packet is ready.
	 * Without the correct checksum, sendto() does not transmit
	 * the packet, nor give an error.
	 */
	icmphdr->icmp_cksum = in_cksum(icmphdr, buflen);

	/* Send the packet and hope for the best!
	 */
	if ((len = sendto(s, buf, buflen, 0,
			(struct sockaddr *)dest, destlen)) < 0)
	{
		fprintf(stderr, "%s: error in sendto\n", prog);
		perror(prog);
		exit (1);
	}
	if (len != buflen)
	{
		fprintf(stderr, "%s: packet truncated on sending\n", prog);
		exit (1);
	}
}

/* Checksum routine for Internet Protocol family headers. This was
 * copied from BSD ping.c.
 */

/*
 * Copyright (c) 1987 Regents of the University of California.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms are permitted
 * provided that the above copyright notice and this paragraph are
 * duplicated in all such forms and that any documentation,
 * advertising materials, and other materials related to such
 * destribution and use acknowledge that the software was developed
 * by the University of California, Berkeley.  The name of the
 * University may not be used to endorse or promote products derived
 * from this software without specific prior written permission.
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
 * WARRANTIES OF MERCHANTIBILITY AND FITNESS FOR A PARTICULAR PURPOSE.
 */

int in_cksum(ptr, nbytes)
u_short *ptr;
int nbytes;
{
	long sum;
	u_short oddbyte;
	u_short answer;

	sum = 0;

	while (nbytes > 1)
	{
		sum += *ptr++;
		nbytes -= 2;
	}

	if (nbytes == 1)
	{
		oddbyte = 0;
		*((u_char *) &oddbyte) = *(u_char *)ptr;
		sum += oddbyte;
	}

	sum = (sum >> 16) + (sum & 0xffff);
	sum += (sum >> 16);
	answer = ~sum;
	return(answer);
}
