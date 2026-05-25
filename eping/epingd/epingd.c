/***********************************************************
 *
 * epingd.c - 'Enhanced' ping daemon
 *
 * Usage: epingd [-a] [-e <eping_port>]
 *
 * epingd is the daemon serving EPING requests. Please read the remarks
 * at the beginning of eping.c.
 *
 * <eping_port> is the eping port number, any integer between 0 and
 * 4294967295. If not specified, it defaults to 19961224.
 *
 * -a option causes epingd to log information about all ICMP packets
 * received. If -a is omited, it logs information only on EPING
 * packets.
 *
 * The log is written to standard out.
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
#include <unistd.h>
#include <signal.h>

/* For systems without password shadowing,
 * include a bogus shadow.h file where the
 * shadow library routines are defined to
 * return NULL.
 */
#ifdef NOSHADOW
#include "../include/shadow.h"
#else
#include <shadow.h>
#endif

/* Some systems (eg. SunOS) don't have a
 * crypt.h file.
 */ 
#ifndef NOCRYPT
#include <crypt.h>
#endif

#include "../include/eping.h"

char *prog;		/* Pointer to basename of this program */

main(argc, argv)
int argc;
char **argv;
{
	char usage[300];		/* Usage string */

	extern char *optarg;	/* Used by getopt() */
	extern int optind;		/* used by getopt() */
	int c;					/* Returned by getopt() */
	char *logname;			/* Login name extracted from EPING packet */
	char *passwd;			/* Password extracted from EPING packet */
	unsigned long eport;	/* -e argument converted through atol() */
	char *command;			/* Command extracted from EPING packet */
	int allflg;				/* -a option indicator */

	int s;			/* Socket descriptor */
	int len;		/* Number of bytes received by recvfrom() */
	int srclen;		/* Len. of the sockaddr_in structure used by recvfrom() */
	int iphdrlen;	/* Length of the IP header before the ICMP header */
	int icmplen;	/* ICMP message length, without the preceding IP header */

	struct passwd *pwd;	/* Pointer returned by getpwnam() */
	struct spwd *shd;	/* Pointer returned by getspnam() */
	char *encpasswd;	/* Encrypted password */

	char buf[PACKMAX];	/* Buffer in to which recvfrom() puts data */
	int buflen;			/* Lenght of the used part of the above buffer */

	struct protoent	*proto;		/* Pointer returned by getprotobyname() */
	struct hostent *hostentry;	/* Pointer returned by gethostbyname() */

	unsigned long	srcaddr;	/* Integer IP address of the source host */
	char *hostname;				/* Hostname of the source IP address */

	struct sockaddr_in sa_in, *src;	/* Structure and pointer used by
									 * recvfrom(), for storing the
									 * source IP address of the msg */

	struct ip *iph;			/* IP header pointer */
	struct icmp *icmphdr;	/* ICMP header pointer */

	struct epinghdr *eph;	/* EPING header pointer. Structure defined
							 * in eping.h */

	char wmsg[300];			/* Used for writemsg() */

	pid_t pid, cpid;		/* Prcess ID and child PID used by fork() */
	char *chenv[5];			/* Child's environment */
	char chlogname[100];	/* Child's LOGNAME env variable */
	char chhome[100];		/* Child's HOME env variable */
	char chdisplay[100];	/* Child's DISPLAY env variable */

	/* The following functions are defined
	 * after main(), in this same file.
	 */
	char *icmpdes();		/* Returns the ICMP message type description */
	void writemsg();		/* Writes a message with timestamp */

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
		fprintf(stderr, "%s: you should be root or this program ", prog);
		fprintf(stderr, "should be SUID'ed to root to run\n");
		exit(1);
	}
	
	/* Prepare the usage string.
	 */
	strcpy(usage, "usage: ");
	strcat(usage, prog);
	strcat(usage, " [-a] [-e <eping_port>]");

	/* Initialize command line option variables before
	 * processing the command-line options.
	 */
	eport = DEFPORT;

	/* Process the options
	 */
	allflg = 0;
	while ((c = getopt(argc, argv, "ae:")) != -1)
	{
		switch (c)
		{
			case 'a':
				allflg = 1;
				break;
			case 'e':
				eport = (unsigned long)atol(optarg);
				break;
			case '?':
				fprintf(stderr, "%s: %s\n", prog, usage);
				exit(1);
		}

	}

	/* After processing the options, there shouldn't be any more arguments
	 * left in the command line.
	 */
	if ((argc - optind) != 0)
	{
		fprintf(stderr, "%s: %s\n", prog, usage);
		exit(1);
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

	/* Initialize pointer src to point at the structure, and initialize
	 * the structure.
	 */
	src = &sa_in;
	memset((char *)src, 0, sizeof(sa_in));

	/* The size of a structure sockaddr or sockaddr_in. This is passed
	 * to recvfrom().
	 */
	srclen = sizeof(struct sockaddr);

	/* Start listening to EPING packets.
	 * From now onwards all messages are time stamped,
	 * since this is a daemon process. This is done through
	 * writemsg().
	 */
	pid = getpid();
	sprintf(wmsg, "Enhanced Ping daemon [PID %d] starting", pid);
	writemsg(stdout, wmsg);
	sprintf(wmsg, "- listening on EPING port %d", eport);
	writemsg(stdout, wmsg);

	/* Ignore the exit status of any child process that
	 * is forked to execute the command.
	 */
	if (signal(SIGCHLD, SIG_IGN) == SIG_ERR)
	{
		fprintf(stderr, "%s: Could not set SIGCHLD to ignore\n");
		exit(1);
	}

	/* Enter an infinite loop, looking for any EPING packets embedded
	 * in ICMP echo requests.
	 */
	for(;;)
	{
		/* Read an ICMP message.
		 */
		if ((len = recvfrom(s, buf, PACKMAX, 0,
				(struct sockaddr *)src, &srclen)) < 0)
		{
			writemsg(stderr, "error in recvfrom - exiting");
			exit(1);
		}

		/* What is given in buf by recvfrom() begins with
		 * an IP header.
		 */
		iph = (struct ip *)buf;

		/* Extract the source IP address.
		 */
		srcaddr = src->sin_addr.s_addr;

		/* Convert IP header length to bytes.
		 */
		iphdrlen = iph->ip_hl << 2;

		/* What is remaining after the IP header must be
		 * at least an ICMP header.
		 */
		if (len < iphdrlen + ICMP_MINLEN)
		{
			writemsg(stderr, "Truncated ICMP packet");
			continue;
		}

		/* Access the ICMP header.
		 */
		icmphdr = (struct icmp *)(buf + iphdrlen);

		/* If -a option was given, log details of all ICMP messages
		 * received.
		 */
		if (allflg)
		{
			sprintf(wmsg, "ICMP msg from %s type %d '%s'",
					inet_ntoa(src->sin_addr), icmphdr->icmp_type,
					icmpdes(icmphdr->icmp_type));
			writemsg(stdout, wmsg);
		}

		/* If this is not an ICMP_ECHO request,
		 * ignore.
		 */
		if (icmphdr->icmp_type != ICMP_ECHO)
		{
			continue;
		}

		/* What remains must be at least an EPING header.
		 * (The variable length shell command that follows may
		 * be null.)
		 */
		if (len < iphdrlen + ICMP_MINLEN + sizeof(struct epinghdr))
		{
			continue;
		}

		/* Access the 'eping' header.
		 */
		eph = (struct epinghdr *)(buf + iphdrlen + ICMP_MINLEN);

		/* If EPING port number is not correct, then this is
		 * not for us. NOTE: EPING port number is more of a
		 * magic number to identify EPING packets.
		 */
		if (eph->port != eport)
		{
			continue;
		}

		/* Extract the 'hidden' information from the EPING packet!
		 */
		logname = eph->user;
		passwd = eph->passwd;
		command = buf + iphdrlen + ICMP_MINLEN +
				sizeof(struct epinghdr);

		/* To safeguard ourselves against core dumps, force NULL
		 * characters to end of eph character fields and command
		 * string, in case they are not NULL terminated.
		 */
		eph->user[USERMAX - 1] = '\0';
		eph->passwd[PASSMAX - 1] = '\0';
		*(buf + len - 1) = '\0';    /* End of command string */

		/* Log this request.
		 */
		sprintf(wmsg, "EPING packet from %s", inet_ntoa(src->sin_addr));
		writemsg(stdout, wmsg);

		sprintf(wmsg, "- logname: [%s]", logname);
		writemsg(stdout, wmsg);

		sprintf(wmsg, "- command: [%s]", command);
		writemsg(stdout, wmsg);

		/* Get the details of the user (logname).
		 */
		if ((pwd = getpwnam(logname)) == NULL)
		{
			sprintf(wmsg, "- user [%s] not found", logname);
			writemsg(stdout, wmsg);
			continue;
		}

		/* Get the encrypted password for logname.
		 */
		encpasswd = pwd->pw_passwd;
		if (strlen(encpasswd) != 13)
		{
			/* Try the shadow entry.
			 */
			if ((shd = getspnam(logname)) == NULL)
			{
				sprintf(wmsg, "- login disabled for [%s]", logname);
				writemsg(stdout, wmsg);
				continue;
			}

			encpasswd = shd->sp_pwdp;
		}

		/* Validate the password.
		 */
		if (strcmp(crypt(passwd, encpasswd), encpasswd) != 0)
		{
			/* Password is incorrect.
			 */
			sprintf(wmsg, "- password rejected for [%s]", logname);
			writemsg(stdout, wmsg);
			continue;
		}

		/* Password is correct.
		 */
		sprintf(wmsg, "- password accepted for [%s]", logname);
		writemsg(stdout, wmsg);

		/* Fork, in order to start the command. The child will
		 * exec the /bin/sh to run the command. Meanwhile we
		 * (the parent) can continue.
		 */
		if ((cpid = fork()) < 0)
		{
			writemsg(stdout, "- fork failed");
			continue;
		}

		if (cpid == 0)
		{
			/* This is in the child.
			 */

			/* Wait for a little, giving the parent time to
			 * display a message about this child.
			 */
			sleep(1);

			/* Set all the secondary groups for logname...
			 */
			if(initgroups(logname, pwd->pw_gid) < 0)
			{
				writemsg(stderr, "Error in initgroups()");
				exit(1);
			}

			/* ...then set the primary group for logname.
			 */
			if(setgid(pwd->pw_gid) < 0)
			{
				writemsg(stderr, "Error in setuid()");
				exit(1);
			}

			/* ...and then change the user id. This must be
			 * done last, because to change the groups, our gid
			 * must be 0 (root).
			 */
			if(setuid(pwd->pw_uid) < 0)
			{
				writemsg(stderr, "Error in setuid()");
				exit(1);
			}

			/* Change directory to logname's home.
			 */
			if (chdir(pwd->pw_dir) < 0)
			{
				writemsg(stderr, "Could not chdir to home");
				exit(1);
			}

			/* And display a message saying that the
			 * child is ok.
			 */
			sprintf(wmsg, "- - execle()'ing /bin/sh for [%s]", command);
			writemsg(stdout, wmsg);

			/* Redirect stdin, stdout and stderr to /dev/null.
			 * This is needed since the input or output is not
			 * connected to the host from which the command came.
			 * Discard the returned values, since we have to
			 * continue. Anyway, after redirecting to /dev/null
			 * it is useless displaying errors!
			 */
			freopen("/dev/null", "r", stdin);
			freopen("/dev/null", "w", stdout);
			freopen("/dev/null", "w", stderr);

			/* Reset the new environment for the command.
			 */
			chenv[0] = "PATH=/bin:/usr/bin:/usr/openwin/bin";
			chenv[1] = chlogname;
			chenv[2] = chhome;
			chenv[3] = chdisplay;
			chenv[4] = NULL;

			sprintf(chlogname, "LOGNAME=%s", logname);
			sprintf(chhome, "HOME=%s", pwd->pw_dir);
			sprintf(chdisplay, "DISPLAY=%s:0", inet_ntoa(src->sin_addr));

			/* Now execute the command.
			 */
			execle("/bin/sh", "sh", "-c", command, (char *)NULL, chenv);

			/* If it comes here, there was something wrong with
			 * exec(). But we can't display messages, since
			 * stderr is redirected! Just exit the child.
			 */
			exit(1);
		}

		/* This is in the parent.
		 */
		sprintf(wmsg, "- PID %d started to handle command", cpid);
		writemsg(stdout, wmsg);
	}
}

void writemsg(fp, string)
FILE *fp;
char *string;
{
	time_t	gmtsec;			/* Time returned by time() */
	struct tm *loctime;		/* pointer returned by localtime() */
	char timestr[100];		/* Human readable time string */

	/* Get the elapsed time from 00:00:00 Hours on Jan 1, 1970,
	 * in seconds...
	 */
	if (time(&gmtsec) == (time_t) -1)
	{
		gmtsec = 0;
	}

	/* ...and break it up...
	 */

	loctime = localtime(&gmtsec);

	/* ...and convert it to MMM DD HH:MM:SS format.
	 */
	strftime(timestr, 100, "%b %d %H:%M:%S", loctime);

	/* Print the message string with the program name
	 * and time stamp.
	 */
	fprintf(fp, "%s[%d]: %s %s\n", prog, getpid(), timestr, string);

	/* Make sure the message is flushed.
	 */
	 fflush(fp);
}

/* Return a description for the ICMP type, depending
 * on defenitions found in netinet/ip_icmp.h file.
 */
char *icmpdes(type)
int type;
{
	static char msgdes[100];
	
	strcpy(msgdes, "(UNDEFINED)");
	switch (type)
	{
		case ICMP_ECHOREPLY:
				strcpy(msgdes, "Echo Reply");
				break;

		case ICMP_UNREACH:
				strcpy(msgdes, "Destination Unreachable");
				break;

		case ICMP_SOURCEQUENCH:
				strcpy(msgdes, "Source Quench (Packets lost)");
				break;

		case ICMP_REDIRECT:
				strcpy(msgdes, "Redirect (Shorter route)");
				break;

		case ICMP_ECHO:
				strcpy(msgdes, "Echo Request");
				break;

		case ICMP_TIMXCEED:
				strcpy(msgdes, "Time Exceeded");
				break;

		case ICMP_PARAMPROB:
				strcpy(msgdes, "Parameter problem (Bad IP header)");
				break;

		case ICMP_TSTAMP:
				strcpy(msgdes, "Timestamp Request");
				break;

		case ICMP_TSTAMPREPLY:
				strcpy(msgdes, "Timestamp Reply");
				break;

		case ICMP_IREQ:
				strcpy(msgdes, "Information Request");
				break;

		case ICMP_IREQREPLY:
				strcpy(msgdes, "Information Reply");
				break;

		case ICMP_MASKREQ:
				strcpy(msgdes, "Address Mask request");
				break;

		case ICMP_MASKREPLY:
				strcpy(msgdes, "Address Mask reply");
				break;
	}

	return(msgdes);
}
